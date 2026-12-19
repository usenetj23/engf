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
        didSet { clientLock.withLock { clientConnected = connection != nil } }
    }
    private let clientLock = NSLock()
    private var clientConnected = false
    private var buffer: [FilterIPC.Event] = []
    private var samples = SampleIdentities.Announcer()
    private var flushScheduled = false
    private static let bufferLimit = FilterLimits.ipcBuffer

    let control = FilterControlInbox()
    let blocklists = BlocklistContentStore(directory: FilterDataProvider.storageURL?.appendingPathComponent("blocklists", isDirectory: true))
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

    var onResolve: (@Sendable (UUID, Bool, AlertDecision.Origin) -> Void)?
    var isEnabled: (@Sendable () -> Bool)?
    var waitingAlerts: (@Sendable () -> [PendingAlert])?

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
        listener.setConnectionCodeSigningRequirement(
            "anchor apple generic and identifier \"\(FilterIPC.appBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\"")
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
        queue.sync {
            self.connection?.invalidate()
            self.connection = newConnection
            self.samples.reset()
        }
        newConnection.resume()
        return true
    }

    private func dropConnection(_ token: ObjectIdentifier) {
        if let current = connection, ObjectIdentifier(current) == token { connection = nil; samples.reset() }
    }


    func send(_ event: FilterIPC.Event) {
        queue.async { [self] in
            if self.buffer.count >= Self.bufferLimit { self.buffer.removeFirst(self.buffer.count - Self.bufferLimit * 3 / 4) }
            self.buffer.append(event)
            guard !self.flushScheduled else { return }
            self.flushScheduled = true
            self.queue.asyncAfter(deadline: .now() + .milliseconds(200)) { self.flush() }
        }
    }

    private func flush() {
        flushScheduled = false
        guard let connection, !buffer.isEmpty else { return }
        guard let app = connection.remoteObjectProxyWithErrorHandler({ [log] error in
            log.error("deliver failed: \(error.localizedDescription, privacy: .public)")
        }) as? FilterAppXPC else { return }
        var announcer = samples
        guard let data = FilterIPC.encode(announcer.compact(buffer)) else { return }
        samples = announcer
        buffer.removeAll(keepingCapacity: true)
        app.deliver(events: data)
    }


    func neighbours(reply: @escaping @Sendable (Data) -> Void) {
        reply(FilterIPC.encode(NeighbourTable.read()) ?? Data())
    }

    func dnsLog(reply: @escaping @Sendable (Data) -> Void) {
        reply(FilterIPC.encode(dns.queryLog.snapshot()) ?? Data())
    }

    func clearDNSLog(reply: @escaping @Sendable (Bool) -> Void) {
        dns.queryLog.clear()
        reply(true)
    }

    func discoverLayer2(reply: @escaping @Sendable (Data) -> Void) {
        guard capturing.withLockIfAvailable({ busy -> Bool in defer { busy = true }; return !busy }) == true else {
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
        guard let ids = EvidenceRequest.validated(request) else {
            log.error("an evidence request was refused: not a list of 1 to \(EvidenceRequest.maximumIDs, privacy: .public) flow ids")
            reply(Data())
            return
        }
        reply(FilterIPC.encode(evidenceRing.take(ids: ids)) ?? Data())
    }

    func register(reply: @escaping @Sendable (Bool) -> Void) {
        reply(isEnabled?() ?? true)
        queue.async { [self] in
            buffer.append(contentsOf: (waitingAlerts?() ?? []).map { .alert($0) })
            flush()
        }
    }

    func apply(configuration: Data, reply: @escaping @Sendable (Bool) -> Void) {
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
        let digest = ConfigurationWatch.digest(of: configuration)
        control.receive(config, digest: digest)
        reply(true)
    }

    func report(_ fault: ConfigurationFault) {
        log.error("configuration fault (\(fault.kind.rawValue, privacy: .public)): \(fault.reason, privacy: .public)")
        send(.configurationFault(fault))
    }

    func recordApplied(digest: String) {
        guard let url = FilterDataProvider.storageDirectory?.appendingPathComponent(Self.digestName) else { return }
        try? Data(digest.utf8).write(to: url, options: .atomic)
    }

    private static let digestName = "configuration.digest"

    func configurationDigest(reply: @escaping @Sendable (String) -> Void) {
        let url = FilterDataProvider.storageURL?.appendingPathComponent(Self.digestName)
        reply(url.flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? "")
    }

    func setEnabled(_ enabled: Bool, reply: @escaping @Sendable (Bool) -> Void) {
        control.receive(enabled: enabled)
        reply(true)
    }

    func countryDatabaseEpoch(reply: @escaping @Sendable (Double) -> Void) {
        reply(countries.buildDate?.timeIntervalSince1970 ?? 0)
    }

    func updateCountryDatabase(_ data: Data, reply: @escaping @Sendable (Bool) -> Void) {
        FilterDataProvider.savesState = true
        _ = FilterDataProvider.storageDirectory
        let installed = countries.install(data)
        if !installed { log.error("the country database sent by the app is not readable") }
        reply(installed)
    }

    func updateDNSProxy(_ data: Data, reply: @escaping @Sendable (Bool) -> Void) {
        guard let settings = DNSProxySettings(data: data) else {
            log.error("the DNS settings sent by the app are not readable")
            reply(false)
            return
        }
        dns.update(settings)
        FilterDataProvider.savesState = true
        if let url = FilterDataProvider.storageDirectory?.appendingPathComponent(Self.dnsSettingsName) { try? data.write(to: url, options: .atomic) }
        reply(true)
    }

    func removeSavedState(reply: @escaping @Sendable (Bool) -> Void) {
        FilterDataProvider.savesState = false
        blocklists.forgetAll()
        guard let dir = FilterDataProvider.storageURL else { reply(false); return }
        try? FileManager.default.removeItem(at: dir)
        let removed = !FileManager.default.fileExists(atPath: dir.path)
        if removed { log.notice("saved state removed for an uninstall") } else { log.error("the saved state could not be removed") }
        reply(removed)
    }

    func resolve(alertID: String, allow: Bool, origin: String) {
        guard let id = UUID(uuidString: alertID) else { return }
        onResolve?(id, allow, AlertDecision.Origin(rawValue: origin) ?? .user)
    }
}
