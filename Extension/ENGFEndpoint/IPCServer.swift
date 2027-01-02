@preconcurrency import Foundation
import ENGFCore
import os
import Security

final class EndpointIPCServer: NSObject, NSXPCListenerDelegate, EndpointProviderXPC, @unchecked Sendable {
    static let shared = EndpointIPCServer()
    private let log = Logger(subsystem: EndpointIPC.extensionBundleID, category: "ipc")
    private let queue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".ipc")
    private let applyQueue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".apply")
    private var listener: NSXPCListener?
    private var connection: NSXPCConnection?
    private var timer: DispatchSourceTimer?
    private var weakenRightDefined = false
    private var vouchedPID: Int32?
    private var proven = ProgramNotices()
    private static let noticePatience: UInt64 = 3_000_000_000

    let engine = CaptureAccessEngine(config: EndpointIPCServer.savedConfig() ?? EndpointIPCServer.normalized(CaptureAccessConfig(ownBundleID: "")))
    let table = CaptureProcessTable()
    private let protection = FileProtectionEngine(config: CaptureAccessConfig(ownBundleID: ""), places: ProtectedPlaces(homes: []))
    private let notices = SystemNoticeQueue()
    private let secrets = SecretEngine(config: CaptureAccessConfig(ownBundleID: ""), places: SecretPlaces(homes: [], children: { _ in [] }))
    private let canaries = CanaryEngine(config: CaptureAccessConfig(ownBundleID: ""), places: CanaryPlaces(homes: [], canaries: []))
    private let autostart = AutostartEngine(config: CaptureAccessConfig(ownBundleID: ""), places: AutostartPlaces(homes: []))
    private let launches = LaunchEngine(config: CaptureAccessConfig(ownBundleID: ""))
    private let launchClient: LaunchClient
    private let telling = TellingLaunchEngine()
    private let encryption = EncryptionEngine(config: CaptureAccessConfig(ownBundleID: ""), places: EncryptionPlaces(homes: []),
                                              save: { EndpointIPCServer.savePaused($0) })
    private let envFiles = EnvFileEngine(config: CaptureAccessConfig(ownBundleID: ""))
    private let hub = ProcessNewsHub()
    private let losses = (0..<12).map { _ in EventLossCounter() }
    private let clients: EndpointClients
    private static let placesInterval: TimeInterval = 300
    private var placesTimer: DispatchSourceTimer?

    override private init() {
        launchClient = LaunchClient(engine: launches, loss: losses[8])
        clients = EndpointClients(
            capture: CaptureClient(engine: engine, table: table, trackerLoss: losses[0], opensLoss: losses[1]),
            protection: FileProtectionClient(engine: protection, loss: losses[2]),
            notices: SystemNoticeClient(queue: notices, loss: losses[3], publish: hub.publish),
            processes: ProcessTreeClient(tree: hub.tree, loss: losses[4], publish: hub.publish),
            secrets: SecretClient(engine: secrets, loss: losses[5], publish: hub.publish),
            canaries: CanaryClient(engine: canaries, loss: losses[6]),
            autostart: AutostartClient(engine: autostart, loss: losses[7]),
            launches: launchClient,
            telling: TellingLaunchClient(engine: telling, loss: losses[9]),
            encryption: EncryptionClient(engine: encryption, loss: losses[10]),
            envFiles: EnvFileClient(engine: envFiles, loss: losses[11], publish: hub.publish))
        super.init()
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

    private static var folderURL: URL? {
        try? FileManager.default.url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: false)
            .appendingPathComponent(EndpointIPC.extensionBundleID, isDirectory: true)
    }

    private static func savedConfig() -> CaptureAccessConfig? {
        guard let url = folderURL?.appendingPathComponent("policy.json"), let data = try? Data(contentsOf: url) else { return nil }
        return CaptureAccessConfig(data: data).map(normalized)
    }

    private static func normalized(_ config: CaptureAccessConfig) -> CaptureAccessConfig {
        var config = config
        config.ownTeamID = teamID
        config.ownBundleID = FilterIPC.appBundleID
        return config
    }

    func start() {
        encryption.restore(Self.savedPaused())
        applyQueue.async { [self] in
            putInForce(engine.currentConfig)
            weakenRightDefined = Self.defineWeakenRight(log: log)
        }
        guard let teamID = Self.teamID else { log.error("No team identifier in the signature; IPC disabled"); return }
        guard let name = EndpointIPC.machServiceName(extensionInfo: Bundle.main.infoDictionary) else {
            log.error("No NSEndpointSecurityMachServiceName in Info.plist; IPC disabled"); return
        }
        let listener = NSXPCListener(machServiceName: name)
        listener.delegate = self
        listener.setConnectionCodeSigningRequirement(EndpointIPC.peerRequirement(identifiers: [FilterIPC.appBundleID, FilterIPC.extensionBundleID], teamID: teamID))
        listener.resume()
        self.listener = listener
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in self?.flush() }
        timer.resume()
        self.timer = timer
        let placesTimer = DispatchSource.makeTimerSource(queue: queue)
        placesTimer.schedule(deadline: .now() + Self.placesInterval, repeating: Self.placesInterval, leeway: .seconds(30))
        placesTimer.setEventHandler { [weak self] in self?.clients.refreshPlaces() }
        placesTimer.resume()
        self.placesTimer = placesTimer
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        newConnection.exportedInterface = NSXPCInterface(with: EndpointProviderXPC.self)
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = NSXPCInterface(with: EndpointAppXPC.self)
        let token = ObjectIdentifier(newConnection)
        let drop: @Sendable () -> Void = { [weak self] in
            guard let server = self else { return }
            server.queue.async { server.dropped(token) }
            server.hub.dropped(token)
        }
        newConnection.invalidationHandler = drop
        newConnection.interruptionHandler = drop
        newConnection.resume()
        return true
    }

    private func dropped(_ token: ObjectIdentifier) {
        guard let current = connection, ObjectIdentifier(current) == token else { return }
        connection = nil
        launches.isAppConnected = false
        encryption.setUser(nil)
        if let pid = vouchedPID { table.forget(pid: pid) }
        vouchedPID = nil
    }

    private func adopt(_ peer: NSXPCConnection) -> Bool {
        if let current = connection, current === peer { return true }
        if let current = connection, current.auditSessionIdentifier != peer.auditSessionIdentifier { return false }
        let previous = connection
        if let pid = vouchedPID { table.forget(pid: pid) }
        connection = peer
        launches.isAppConnected = true
        encryption.setUser(peer.effectiveUserIdentifier)
        vouchedPID = peer.processIdentifier
        table.vouch(pid: peer.processIdentifier, as: CaptureResponsible(path: "", signingID: FilterIPC.appBundleID, teamID: Self.teamID))
        previous?.invalidate()
        clients.refreshPlaces()
        return true
    }

    private func flush() {
        guard let connection else { return }
        let app = ObjectIdentifier(connection), events = engine.drainEvents()
        let reports = EndpointReports(fileChanges: protection.drain(), notices: notices.drain(), secretReads: secrets.drain(),
                                      canaryChanges: canaries.drain(), autostartChanges: autostart.drain(), launchDenials: launches.drain(),
                                      launchQuestions: launches.drainQuestions(), tellingLaunches: telling.drain(),
                                      encryptions: encryption.drain())
        let envReads = EndpointReports(secretReads: envFiles.drain())
        let held = proven
        proven = ProgramNotices()
        deliver(held)
        ProgramNotices(opens: events, reports: [reports, envReads]).prove(within: Self.noticePatience) { [weak self] notices in
            guard let self else { return }
            queue.async {
                self.deliver(self.connection.map(ObjectIdentifier.init) == app ? notices : notices.withoutPaused)
            }
        }
    }

    private func deliver(_ notices: ProgramNotices) {
        guard !notices.isEmpty else { return }
        guard let connection else { proven = proven + notices; return }
        guard let app = connection.remoteObjectProxyWithErrorHandler({ [log] in log.error("deliver failed: \($0.localizedDescription, privacy: .public)") }) as? EndpointAppXPC
        else { return }
        for batch in EndpointIPC.batches(notices.opens) { app.deliver(events: batch) }
        for batch in notices.reports.flatMap({ EndpointIPC.batches($0) }) { app.deliver(reports: batch) }
    }

    private var capabilities: EndpointCapabilities {
        var states = clients.capabilities
        if states.envFiles == .running { states.missesEnvFiles = envFiles.missesFiles }
        return states
    }

    func register(reply: @escaping @Sendable (Data) -> Void) {
        var paused: [EncryptionEvent] = []
        if let peer = NSXPCConnection.current() {
            guard queue.sync(execute: { adopt(peer) }) else {
                let status = EndpointStatus(client: clients.capabilities.overall, connectedElsewhere: true)
                return reply(EndpointIPC.encode(status) ?? Data())
            }
            paused = encryption.pausedPrograms(of: peer.effectiveUserIdentifier).map { event in
                var event = event
                event.process = event.process.settled()
                return event
            }
        }
        var status = EndpointStatus(client: clients.capabilities.overall, capabilities: capabilities,
                                    droppedEvents: engine.droppedEvents + protection.dropped + notices.dropped + secrets.dropped + canaries.dropped + autostart.dropped
                                        + launches.dropped + telling.dropped + encryption.dropped + envFiles.dropped,
                                    lostEvents: losses.reduce(0) { $0 + $1.total },
                                    policy: engine.currentConfig, paused: paused)
        while !status.paused.isEmpty, EndpointIPC.encode(status).map({ $0.count > EndpointIPC.maximumMessageSize }) ?? true {
            status.paused.removeFirst((status.paused.count + 1) / 2)
        }
        reply(EndpointIPC.encode(status) ?? Data())
    }

    func followProcesses() {
        guard let peer = NSXPCConnection.current(), peer.effectiveUserIdentifier == 0, EndpointIPC.isFilter(pid: peer.processIdentifier) else {
            log.error("refused to send news about processes: the peer is not the filter")
            return
        }
        hub.follow(peer)
    }

    func apply(policy: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        let peer = NSXPCConnection.current().map(ObjectIdentifier.init)
        let isFromApp = queue.sync { peer != nil && connection.map(ObjectIdentifier.init) == peer }
        applyQueue.async { [self] in
            let result = !isFromApp ? .notAuthorized : applyNow(policy: policy, authorization: authorization)
            if result != .accepted { log.error("policy not applied: \(result.rawValue, privacy: .public)") }
            reply(EndpointIPC.encode(EndpointApplyAnswer(result: result, policy: engine.currentConfig, capabilities: capabilities)) ?? Data())
        }
    }

    private func applyNow(policy: Data, authorization: Data) -> EndpointApplyResult {
        guard let decoded = CaptureAccessConfig(data: policy) else { return .malformed }
        let config = Self.normalized(decoded)
        let current = engine.currentConfig
        if config == current { return .accepted }
        if config.weakens(comparedTo: current) {
            if !weakenRightDefined { weakenRightDefined = Self.defineWeakenRight(log: log) }
            guard weakenRightDefined, Self.isAuthorized(authorization) else { return .notAuthorized }
        }
        guard save(config) else { return .notSaved }
        putInForce(config)
        return .accepted
    }

    private func putInForce(_ config: CaptureAccessConfig) {
        engine.update(config)
        protection.update(config: config)
        secrets.update(config: config)
        canaries.update(config: config)
        autostart.update(config: config)
        encryption.update(config: config)
        envFiles.update(config: config)
        if launches.update(config: config) { launchClient.policyChanged() }
        hub.setFollowing(clients.apply(config).processes == .running)
    }

    private func save(_ config: CaptureAccessConfig) -> Bool {
        guard let data = EndpointIPC.encode(config) else { return false }
        do {
            try Self.write(data, named: "policy.json")
            return true
        } catch {
            log.error("saving the policy failed: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    private static func write(_ data: Data, named name: String) throws {
        guard let folder = folderURL else { throw CocoaError(.fileNoSuchFile) }
        let files = FileManager.default
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
        try data.write(to: folder.appendingPathComponent(name), options: .atomic)
    }

    private static func savedPaused() -> [EncryptionEvent] {
        guard let url = folderURL?.appendingPathComponent("paused.json"), let data = try? Data(contentsOf: url) else { return [] }
        return (try? JSONDecoder().decode([EncryptionEvent].self, from: data)) ?? []
    }

    private static func savePaused(_ events: [EncryptionEvent]) -> Bool {
        do {
            try write(JSONEncoder().encode(events), named: "paused.json")
            return true
        } catch {
            shared.log.error("saving the paused programs failed: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }


    private static func defineWeakenRight(log: Logger) -> Bool {
        var ref: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &ref) == errAuthorizationSuccess, let ref else { return false }
        defer { AuthorizationFree(ref, [.destroyRights]) }
        let status = AuthorizationRightSet(ref, EndpointIPC.weakenRight, EndpointIPC.weakenRightRule as CFDictionary,
                                           "eNGF wants to allow more, or watch less, than its Endpoint Security extension does now." as CFString, nil, nil)
        if status != errAuthorizationSuccess { log.error("could not define the authorization right: \(status, privacy: .public)") }
        return status == errAuthorizationSuccess
    }

    private static func isAuthorized(_ form: Data) -> Bool {
        guard form.count == EndpointIPC.authorizationFormLength else { return false }
        var external = AuthorizationExternalForm()
        withUnsafeMutableBytes(of: &external.bytes) { _ = form.copyBytes(to: $0) }
        var ref: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&external, &ref) == errAuthorizationSuccess, let ref else { return false }
        defer { AuthorizationFree(ref, [.destroyRights]) }
        return EndpointIPC.weakenRight.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer in
                var rights = AuthorizationRights(count: 1, items: pointer)
                return AuthorizationCopyRights(ref, &rights, nil, [.extendRights, .interactionAllowed], nil) == errAuthorizationSuccess
            }
        }
    }
}
