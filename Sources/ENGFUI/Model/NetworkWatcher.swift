import Foundation
import Network
import CoreWLAN
import CoreLocation
import SystemConfiguration
import ENGFCore

public enum WiFiNameAccess: Sendable, Hashable {
    case notDetermined, denied, authorised

    static func from(_ status: CLAuthorizationStatus) -> WiFiNameAccess {
        switch status {
        case .notDetermined: .notDetermined
        case .authorizedAlways: .authorised
        default: .denied
        }
    }
}

final class NetworkWatcher: NSObject, CLLocationManagerDelegate {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "io.github.usenetj23.engf.network-watcher")
    private let manager = CLLocationManager()
    private let onChange: @MainActor (NetworkContext) -> Void
    private let onAccess: @MainActor (WiFiNameAccess) -> Void
    private var path: NWPath?
    nonisolated(unsafe) private var serviceStore: SCDynamicStore?

    init(onChange: @escaping @MainActor (NetworkContext) -> Void, onAccess: @escaping @MainActor (WiFiNameAccess) -> Void) {
        self.onChange = onChange
        self.onAccess = onAccess
        super.init()
        manager.delegate = self
        onAccess(WiFiNameAccess.from(manager.authorizationStatus))
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                self?.path = path
                self?.report()
            }
        }
        monitor.start(queue: queue)
        watchServices()
    }

    deinit {
        monitor.cancel()
        if let serviceStore { SCDynamicStoreSetDispatchQueue(serviceStore, nil) }
    }

    private func watchServices() {
        let box = WeakWatcher(self)
        var context = WeakWatcher.context(for: box)
        guard let store = SCDynamicStoreCreate(nil, "eNGF" as CFString, WeakWatcher.callback, &context) else { return }
        let patterns = ["State:/Network/Service/[^/]+/IPv4", "State:/Network/Service/[^/]+/IPv6"] as CFArray
        guard SCDynamicStoreSetNotificationKeys(store, nil, patterns),
              SCDynamicStoreSetDispatchQueue(store, queue) else { return }
        serviceStore = store
    }

    func requestAccess() { manager.requestWhenInUseAuthorization() }

    fileprivate func storeChanged() { report() }

    private func report() {
        guard let path else { return }
        let authorised = WiFiNameAccess.from(manager.authorizationStatus) == .authorised
        var context = NetworkContext(ssid: authorised && path.usesInterfaceType(.wifi) ? CWWiFiClient.shared().interface()?.ssid() : nil,
                                     isEthernet: path.status == .satisfied && path.usesInterfaceType(.wiredEthernet),
                                     isExpensive: path.status == .satisfied && path.isExpensive)
        context.isTunneled = VPNState.carriesTraffic(path)
        context.activeKinds = ActiveInterfaces.kinds(of: path)
        context.interfaces = ActiveInterfaces.interfaces(of: path)
        context.pathKey = ExitRefreshPlanner.networkKey(of: path)
        onChange(context)
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let status = manager.authorizationStatus
        Task { @MainActor in
            onAccess(WiFiNameAccess.from(status))
            report()
        }
    }
}

private nonisolated final class WeakWatcher: @unchecked Sendable {
    weak var watcher: NetworkWatcher?
    init(_ watcher: NetworkWatcher) { self.watcher = watcher }

    static func context(for box: WeakWatcher) -> SCDynamicStoreContext {
        SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(box).toOpaque(),
                              retain: { UnsafeRawPointer(Unmanaged<WeakWatcher>.fromOpaque($0).retain().toOpaque()) },
                              release: { Unmanaged<WeakWatcher>.fromOpaque($0).release() }, copyDescription: nil)
    }

    static let callback: SCDynamicStoreCallBack = { _, _, info in
        guard let info, let watcher = Unmanaged<WeakWatcher>.fromOpaque(info).takeUnretainedValue().watcher else { return }
        Task { @MainActor in watcher.storeChanged() }
    }
}

enum WiFiState {
    static func currentBSSID() -> String? {
        CWWiFiClient.shared().interface()?.bssid()
    }
}
