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

    let engine = CaptureAccessEngine(config: EndpointIPCServer.savedConfig() ?? EndpointIPCServer.normalized(CaptureAccessConfig(ownBundleID: "")))
    let table = CaptureProcessTable()
    private let clientState = OSAllocatedUnfairLock(initialState: EndpointClientState.starting)
    func setClientState(_ value: EndpointClientState) { clientState.withLock { $0 = value } }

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
        applyQueue.async { [self] in weakenRightDefined = Self.defineWeakenRight(log: log) }
        guard let teamID = Self.teamID else { log.error("No team identifier in the signature; IPC disabled"); return }
        guard let name = EndpointIPC.machServiceName(extensionInfo: Bundle.main.infoDictionary) else {
            log.error("No NSEndpointSecurityMachServiceName in Info.plist; IPC disabled"); return
        }
        let listener = NSXPCListener(machServiceName: name)
        listener.delegate = self
        listener.setConnectionCodeSigningRequirement(EndpointIPC.peerRequirement(identifier: FilterIPC.appBundleID, teamID: teamID))
        listener.resume()
        self.listener = listener
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in self?.flush() }
        timer.resume()
        self.timer = timer
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        newConnection.exportedInterface = NSXPCInterface(with: EndpointProviderXPC.self)
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = NSXPCInterface(with: EndpointAppXPC.self)
        let token = ObjectIdentifier(newConnection)
        let drop: @Sendable () -> Void = { [weak self] in
            guard let server = self else { return }
            server.queue.async { server.dropped(token) }
        }
        newConnection.invalidationHandler = drop
        newConnection.interruptionHandler = drop
        newConnection.resume()
        return true
    }

    private func dropped(_ token: ObjectIdentifier) {
        guard let current = connection, ObjectIdentifier(current) == token else { return }
        connection = nil
        if let pid = vouchedPID { table.forget(pid: pid) }
        vouchedPID = nil
    }

    private func adopt(_ peer: NSXPCConnection) -> Bool {
        if let current = connection, current === peer { return true }
        if let current = connection, current.auditSessionIdentifier != peer.auditSessionIdentifier { return false }
        let previous = connection
        if let pid = vouchedPID { table.forget(pid: pid) }
        connection = peer
        vouchedPID = peer.processIdentifier
        table.vouch(pid: peer.processIdentifier, as: CaptureResponsible(path: "", signingID: FilterIPC.appBundleID, teamID: Self.teamID))
        previous?.invalidate()
        return true
    }

    private func flush() {
        guard let connection else { return }
        let events = engine.drainEvents()
        guard !events.isEmpty,
              let app = connection.remoteObjectProxyWithErrorHandler({ [log] in log.error("deliver failed: \($0.localizedDescription, privacy: .public)") }) as? EndpointAppXPC
        else { return }
        for batch in EndpointIPC.batches(events) { app.deliver(events: batch) }
    }

    func register(reply: @escaping @Sendable (Data) -> Void) {
        var elsewhere = false
        if let peer = NSXPCConnection.current() { elsewhere = queue.sync { !adopt(peer) } }
        let status = EndpointStatus(client: clientState.withLock { $0 }, droppedEvents: engine.droppedEvents,
                                    policy: engine.currentConfig, connectedElsewhere: elsewhere)
        reply(EndpointIPC.encode(status) ?? Data())
    }

    func apply(policy: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        applyQueue.async { [self] in
            let result = applyNow(policy: policy, authorization: authorization)
            if result != .accepted { log.error("policy not applied: \(result.rawValue, privacy: .public)") }
            reply(EndpointIPC.encode(EndpointApplyAnswer(result: result, policy: engine.currentConfig)) ?? Data())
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
        engine.update(config)
        return .accepted
    }

    private func save(_ config: CaptureAccessConfig) -> Bool {
        guard let folder = Self.folderURL, let data = EndpointIPC.encode(config) else { return false }
        let files = FileManager.default
        do {
            try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
            try data.write(to: folder.appendingPathComponent("policy.json"), options: .atomic)
            return true
        } catch {
            log.error("saving the policy failed: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }


    private static func defineWeakenRight(log: Logger) -> Bool {
        var ref: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &ref) == errAuthorizationSuccess, let ref else { return false }
        defer { AuthorizationFree(ref, [.destroyRights]) }
        let status = AuthorizationRightSet(ref, EndpointIPC.weakenRight, EndpointIPC.weakenRightRule as CFDictionary,
                                           "eNGF wants to let more programs capture network traffic." as CFString, nil, nil)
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
