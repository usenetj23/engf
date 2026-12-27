@preconcurrency import Foundation
import ENGFCore
import os

final class IPCServer: NSObject, NSXPCListenerDelegate, FilterProviderXPC, @unchecked Sendable {
    static let shared = IPCServer()
    private let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "ipc")
    private let queue = DispatchQueue(label: FilterIPC.extensionBundleID + ".ipc")
    private let capturing = OSAllocatedUnfairLock(initialState: false)
    private var listener: NSXPCListener?
    private var connection: NSXPCConnection? {
        didSet {
            let connected = connection != nil
            let changed = clientLock.withLock { () -> Bool in defer { clientConnected = connected }; return clientConnected != connected }
            if changed { onClientChange?(connected) }
        }
    }
    private var holder = ConnectionHolder()
    private let clientLock = NSLock()
    private var clientConnected = false
    private var buffer: [FilterIPC.Event] = []
    private var notices = HeldNotices()
    private var samples = SampleIdentities.Announcer()
    private var flushScheduled = false
    private var traffic = TrafficCoalescer()
    private var trafficReleasedAt: TimeInterval = 0
    private static let bufferLimit = FilterLimits.ipcBuffer

    let control = FilterControlInbox()
    static let blocklistFolder = "blocklists"
    let blocklists = BlocklistContentStore(directory: FilterDataProvider.storageURL?.appendingPathComponent(blocklistFolder, isDirectory: true))
    let evidenceRing = EvidenceRing()
    let countries = CountryDatabaseStore(directory: FilterDataProvider.storageURL)
    let dns = IPCServer.restoredDNSEngine()
    private static let dnsSettingsName = "dns.json"

    private static func restoredDNSEngine() -> DNSProxyEngine {
        let engine = DNSProxyEngine()
        engine.onCommandAnswer = { IPCServer.shared.send(.dnsCommand($0)) }
        if let url = FilterDataProvider.storageURL?.appendingPathComponent(dnsSettingsName), let data = try? Data(contentsOf: url), let saved = DNSProxySettings(data: data) {
            engine.update(saved)
        }
        return engine
    }

    private struct Hooks {
        var onResolve: (@Sendable (UUID, Bool, AlertDecision.Origin?) -> Void)?
        var onClientChange: (@Sendable (Bool) -> Void)?
        var waitingAlerts: (@Sendable () -> [PendingAlert])?
    }
    private let hooks = OSAllocatedUnfairLock(initialState: Hooks())

    var onResolve: (@Sendable (UUID, Bool, AlertDecision.Origin?) -> Void)? {
        get { hooks.withLock { $0.onResolve } }
        set { hooks.withLock { $0.onResolve = newValue } }
    }
    var onClientChange: (@Sendable (Bool) -> Void)? {
        get { hooks.withLock { $0.onClientChange } }
        set { hooks.withLock { $0.onClientChange = newValue } }
    }
    var waitingAlerts: (@Sendable () -> [PendingAlert])? {
        get { hooks.withLock { $0.waitingAlerts } }
        set { hooks.withLock { $0.waitingAlerts = newValue } }
    }

    var hasClient: Bool { clientLock.withLock { clientConnected } }

    func start() {
        guard let teamID = Self.teamID else {
            log.error("No team identifier in the extension's signature; IPC disabled")
            return
        }
        guard let name = FilterIPC.machServiceName(extensionInfo: Bundle.main.infoDictionary) else {
            log.error("No NEMachServiceName in the extension's Info.plist; IPC disabled")
            return
        }
        let listener = NSXPCListener(machServiceName: name)
        listener.delegate = self
        listener.setConnectionCodeSigningRequirement(EndpointIPC.peerRequirement(identifier: FilterIPC.appBundleID, teamID: teamID))
        listener.resume()
        self.listener = listener
    }

    static let teamID: String? = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }()

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        newConnection.exportedInterface = NSXPCInterface(with: FilterProviderXPC.self)
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = NSXPCInterface(with: FilterAppXPC.self)
        let token = ObjectIdentifier(newConnection)
        let drop: @Sendable () -> Void = { [weak self] in
            guard let server = self else { return }
            server.queue.async { server.dropConnection(token) }
        }
        newConnection.invalidationHandler = drop
        newConnection.interruptionHandler = drop
        newConnection.resume()
        return true
    }

    private func dropConnection(_ token: ObjectIdentifier) {
        if holder.ended(token) { connection = nil; samples.reset() }
    }

    private func adopt(_ peer: NSXPCConnection) -> Bool {
        switch holder.register(ObjectIdentifier(peer), session: peer.auditSessionIdentifier) {
        case .alreadyHeld: return true
        case .refused:
            log.notice("eNGF of another user session holds the filter; a connection was refused")
            return false
        case .adopted:
            let previous = connection
            connection = peer
            samples.reset()
            previous?.invalidate()
            return true
        }
    }

    private var isFromHolder: Bool {
        guard let peer = NSXPCConnection.current() else { return false }
        return queue.sync { holder.holds(ObjectIdentifier(peer)) }
    }


    func send(_ event: FilterIPC.Event) {
        queue.async { [self] in
            if notices.keep(event) {
            } else if traffic.add(event) {
                if traffic.count >= Self.bufferLimit { buffer = traffic.merge(into: buffer, releasingAll: true) }
            } else {
                buffer.append(event)
            }
            if buffer.count >= Self.bufferLimit { buffer.removeFirst(buffer.count - Self.bufferLimit * 3 / 4) }
            scheduleFlush()
        }
    }

    func releaseTraffic() {
        queue.async { [self] in
            buffer = traffic.merge(into: buffer, releasingAll: true)
            if buffer.count >= Self.bufferLimit { buffer.removeFirst(buffer.count - Self.bufferLimit * 3 / 4) }
            trafficReleasedAt = ProcessInfo.processInfo.systemUptime
            flush()
        }
    }

    private func scheduleFlush() {
        guard !flushScheduled else { return }
        flushScheduled = true
        queue.asyncAfter(deadline: .now() + .milliseconds(200)) { self.flush() }
    }

    private func flush() {
        flushScheduled = false
        guard let connection else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let releasesAll = now - trafficReleasedAt >= TrafficCoalescer.interval
        if releasesAll { trafficReleasedAt = now }
        buffer = traffic.merge(into: buffer, releasingAll: releasesAll)
        if !traffic.isEmpty { scheduleFlush() }
        guard !buffer.isEmpty || !notices.isEmpty else { return }
        guard let app = connection.remoteObjectProxyWithErrorHandler({ [log] error in
            log.error("deliver failed: \(error.localizedDescription, privacy: .public)")
        }) as? FilterAppXPC else { return }
        let kept = notices.take()
        var announcer = samples
        guard let data = FilterIPC.encode(announcer.compact(kept + buffer)) else {
            for notice in kept { _ = notices.keep(notice) }
            return
        }
        samples = announcer
        buffer.removeAll(keepingCapacity: true)
        app.deliver(events: data)
    }


    func neighbours(reply: @escaping @Sendable (Data) -> Void) {
        guard isFromHolder else { reply(Data()); return }
        reply(FilterIPC.encode(NeighbourTable.read()) ?? Data())
    }

    func dnsLog(reply: @escaping @Sendable (Data) -> Void) {
        reply(isFromHolder ? FilterIPC.encode(dns.queryLog.snapshot()) ?? Data() : Data())
    }

    func clearDNSLog(reply: @escaping @Sendable (Bool) -> Void) {
        guard isFromHolder else { reply(false); return }
        dns.queryLog.clear()
        reply(true)
    }

    func discoverLayer2(reply: @escaping @Sendable (Data) -> Void) {
        guard isFromHolder, capturing.withLockIfAvailable({ busy -> Bool in defer { busy = true }; return !busy }) == true else {
            reply(Data()); return
        }
        DispatchQueue.global(qos: .utility).async { [self] in
            let interfaces = InterfaceResolver().linkSubnets(refreshing: true).map(\.name)
            let found = Layer2.capture(interfaces: Array(Set(interfaces)).sorted(), duration: 35)
            log.info("Layer 2 discovery: \(interfaces.count) interfaces, \(found.count) devices")
            capturing.withLock { $0 = false }
            reply(FilterIPC.encode(found) ?? Data())
        }
    }

    func evidence(for request: Data, reply: @escaping @Sendable (Data) -> Void) {
        guard isFromHolder else { reply(Data()); return }
        guard let ids = EvidenceRequest.validated(request) else {
            log.error("an evidence request was refused: not a list of 1 to \(EvidenceRequest.maximumIDs, privacy: .public) flow ids")
            reply(Data())
            return
        }
        reply(FilterIPC.encode(evidenceRing.take(ids: ids)) ?? Data())
    }

    func register(reply: @escaping @Sendable (Bool) -> Void) {
        guard let peer = NSXPCConnection.current(), queue.sync(execute: { adopt(peer) }) else { reply(false); return }
        reply(true)
        queue.async { [self] in
            buffer.append(contentsOf: (waitingAlerts?() ?? []).map { .alert($0) })
            flush()
        }
    }

    private let intake = DispatchQueue(label: FilterIPC.extensionBundleID + ".intake", qos: .userInitiated)

    func apply(configuration: Data, reply: @escaping @Sendable (Bool) -> Void) {
        guard isFromHolder else { reply(false); return }
        intake.async { [self] in take(configuration, reply: reply) }
    }

    private func take(_ configuration: Data, reply: @escaping @Sendable (Bool) -> Void) {
        let update: ConfigurationUpdate
        switch ConfigurationGate.decode(configuration) {
        case .failure(let fault):
            report(fault)
            reply(true)
            return
        case .success(let decoded):
            update = decoded
        }
        FilterDataProvider.savesState = true
        guard let config = blocklists.merge(update) else {
            log.error("configuration refers to a blocklist this extension does not have; asking for every list")
            reply(false)
            return
        }
        FilterDataProvider.reportListStorage(of: config)
        let digest = ConfigurationWatch.digest(of: configuration)
        control.receive(config, digest: digest)
        reply(true)
    }

    func report(_ fault: ConfigurationFault) {
        log.error("configuration fault (\(fault.kind.rawValue, privacy: .public)): \(fault.reason, privacy: .public)")
        send(.configurationFault(fault))
    }

    func recordApplied(digest: String) {
        inForce.withLock { $0 = digest }
        guard let url = FilterDataProvider.storageDirectory?.appendingPathComponent(Self.digestName) else { return }
        do { try ProtectedFile.write(Data(digest.utf8), to: url) } catch {
            log.error("the digest of the applied configuration was not saved: \(error.reason, privacy: .public)")
        }
    }

    private static let digestName = "configuration.digest"

    private let inForce = OSAllocatedUnfairLock<String?>(initialState: nil)

    func noteInForce(digest: String?) { inForce.withLock { $0 = digest } }

    func configurationDigest(reply: @escaping @Sendable (String) -> Void) {
        guard isFromHolder else { reply(""); return }
        if let digest = inForce.withLock({ $0 }) { reply(digest); return }
        let url = FilterDataProvider.storageURL?.appendingPathComponent(Self.digestName)
        reply(url.flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? "")
    }

    func setEnabled(_ enabled: Bool, reply: @escaping @Sendable (Bool) -> Void) {
        guard isFromHolder else { reply(false); return }
        control.receive(enabled: enabled)
        reply(true)
    }

    func countryDatabaseEpoch(reply: @escaping @Sendable (Double) -> Void) {
        reply(countries.buildDate?.timeIntervalSince1970 ?? 0)
    }

    func updateCountryDatabase(_ data: Data, reply: @escaping @Sendable (Bool) -> Void) {
        guard isFromHolder else { reply(false); return }
        FilterDataProvider.savesState = true
        _ = FilterDataProvider.storageDirectory
        let installed = countries.install(data)
        if !installed { log.error("the country database sent by the app is not readable") }
        reply(installed)
    }

    func updateDNSProxy(_ data: Data, reply: @escaping @Sendable (Bool) -> Void) {
        guard isFromHolder else { reply(false); return }
        guard let settings = DNSProxySettings(data: data) else {
            log.error("the DNS settings sent by the app are not readable")
            reply(false)
            return
        }
        dns.update(settings)
        FilterDataProvider.savesState = true
        if let url = FilterDataProvider.storageDirectory?.appendingPathComponent(Self.dnsSettingsName) {
            do { try ProtectedFile.write(data, to: url) } catch { log.error("the DNS settings were not saved: \(error.reason, privacy: .public)") }
        }
        reply(true)
    }

    func removeSavedState(reply: @escaping @Sendable (Bool) -> Void) {
        guard isFromHolder else { reply(false); return }
        FilterDataProvider.savesState = false
        blocklists.forgetAll()
        guard let dir = FilterDataProvider.storageURL else { reply(false); return }
        let kept = FilterDataProvider.keptOnRemoval
        let removed: Bool
        if kept.isEmpty {
            try? FileManager.default.removeItem(at: dir)
            removed = !FileManager.default.fileExists(atPath: dir.path)
        } else {
            let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
            for name in names where !kept.contains(name) { try? FileManager.default.removeItem(at: dir.appendingPathComponent(name)) }
            removed = Set((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).isSubset(of: kept)
        }
        if removed { FilterDataProvider.deleteVaultKey() }
        if removed { log.notice("saved state removed for an uninstall") } else { log.error("the saved state could not be removed") }
        reply(removed)
    }

    func resolve(alertID: String, allow: Bool, origin: String) {
        guard isFromHolder, let id = UUID(uuidString: alertID) else { return }
        onResolve?(id, allow, AlertDecision.Origin(rawValue: origin))
    }
}
