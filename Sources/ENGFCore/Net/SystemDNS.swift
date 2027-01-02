import Foundation
import SystemConfiguration

public struct SystemDNS: Sendable, Equatable {
    public struct Scoped: Sendable, Equatable {
        public var domains: [String]
        public var servers: [String]

        public init(domains: [String], servers: [String]) { self.domains = domains; self.servers = servers }
    }

    public var servers: [String]
    public var scoped: [Scoped]

    public init(entries: [[String: Any]]) {
        var servers: [String] = [], scoped: [Scoped] = []
        for entry in entries {
            guard let addresses = entry["ServerAddresses"] as? [String], !addresses.isEmpty else { continue }
            let domains = entry["SupplementalMatchDomains"] as? [String] ?? []
            if domains.isEmpty || domains.contains("") {
                servers += addresses.filter { !servers.contains($0) }
            } else {
                scoped.append(Scoped(domains: domains, servers: addresses))
            }
        }
        self.servers = servers
        self.scoped = scoped
    }
}

public final class SystemDNSMonitor {
    private final class Report: Sendable {
        let onChange: @Sendable (SystemDNS) -> Void
        init(_ onChange: @escaping @Sendable (SystemDNS) -> Void) { self.onChange = onChange }
    }

    private static let keys = ["State:/Network/Global/DNS"]
    private static let patterns = ["State:/Network/Service/[^/]+/DNS"]

    private let store: SCDynamicStore

    public init?(onChange: @escaping @Sendable (SystemDNS) -> Void) {
        let report = Report(onChange)
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(report).toOpaque(),
                                            retain: { UnsafeRawPointer(Unmanaged<Report>.fromOpaque($0).retain().toOpaque()) },
                                            release: { Unmanaged<Report>.fromOpaque($0).release() }, copyDescription: nil)
        let changed: SCDynamicStoreCallBack = { store, _, info in
            guard let info else { return }
            Unmanaged<Report>.fromOpaque(info).takeUnretainedValue().onChange(SystemDNSMonitor.read(store))
        }
        let created = withExtendedLifetime(report) { SCDynamicStoreCreate(nil, "eNGF DNS" as CFString, changed, &context) }
        guard let store = created,
              SCDynamicStoreSetNotificationKeys(store, Self.keys as CFArray, Self.patterns as CFArray) else { return nil }
        let queue = DispatchQueue(label: "dns.system")
        queue.suspend()
        defer { queue.resume() }
        guard SCDynamicStoreSetDispatchQueue(store, queue) else { return nil }
        self.store = store
        onChange(Self.read(store))
    }

    deinit { SCDynamicStoreSetDispatchQueue(store, nil) }

    private static func read(_ store: SCDynamicStore) -> SystemDNS {
        let found = SCDynamicStoreCopyMultiple(store, keys as CFArray, patterns as CFArray) as? [String: [String: Any]] ?? [:]
        return SystemDNS(entries: found.sorted { $0.key < $1.key }.map(\.value))
    }
}
