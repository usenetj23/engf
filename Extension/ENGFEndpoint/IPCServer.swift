@preconcurrency import Foundation
import ENGFCore
import os

final class EndpointIPCServer: NSObject, NSXPCListenerDelegate, EndpointProviderXPC, @unchecked Sendable {
    static let shared = EndpointIPCServer()
    private let log = Logger(subsystem: EndpointIPC.extensionBundleID, category: "ipc")
    private let queue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".ipc")
    private var listener: NSXPCListener?
    private var connection: NSXPCConnection?
    private var timer: DispatchSourceTimer?

    let engine = CaptureAccessEngine(config: EndpointIPCServer.savedConfig()
        ?? CaptureAccessConfig(mode: .off, ownTeamID: EndpointIPCServer.teamID, ownBundleID: FilterIPC.appBundleID))
    private let clientRunning = OSAllocatedUnfairLock(initialState: false)
    func setClientRunning(_ value: Bool) { clientRunning.withLock { $0 = value } }

    static let teamID: String? = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }()

    private static var policyURL: URL? {
        try? FileManager.default.url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: false)
            .appendingPathComponent(EndpointIPC.extensionBundleID, isDirectory: true).appendingPathComponent("policy.json")
    }

    private static func savedConfig() -> CaptureAccessConfig? {
        guard let url = policyURL, let data = try? Data(contentsOf: url) else { return nil }
        return CaptureAccessConfig(data: data)
    }

    func start() {
        guard let teamID = Self.teamID else { log.error("No team identifier in the signature; IPC disabled"); return }
        guard let name = EndpointIPC.machServiceName(extensionInfo: Bundle.main.infoDictionary) else {
            log.error("No NSEndpointSecurityMachServiceName in Info.plist; IPC disabled"); return
        }
        let listener = NSXPCListener(machServiceName: name)
        listener.delegate = self
        listener.setConnectionCodeSigningRequirement(
            "anchor apple generic and identifier \"\(FilterIPC.appBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\"")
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
            server.queue.async { if let c = server.connection, ObjectIdentifier(c) == token { server.connection = nil } }
        }
        newConnection.invalidationHandler = drop
        newConnection.interruptionHandler = drop
        queue.sync { self.connection?.invalidate(); self.connection = newConnection }
        newConnection.resume()
        return true
    }

    private func flush() {
        guard let connection else { return }
        let events = engine.drainEvents()
        guard !events.isEmpty, let data = EndpointIPC.encode(events),
              let app = connection.remoteObjectProxyWithErrorHandler({ [log] in log.error("deliver failed: \($0.localizedDescription, privacy: .public)") }) as? EndpointAppXPC
        else { return }
        app.deliver(events: data)
    }

    func register(reply: @escaping @Sendable (Bool) -> Void) { reply(clientRunning.withLock { $0 }) }

    func apply(policy: Data, reply: @escaping @Sendable (Bool) -> Void) {
        guard let config = CaptureAccessConfig(data: policy) else { reply(false); return }
        engine.update(config)
        if let url = Self.policyURL {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
            try? policy.write(to: url, options: .atomic)
        }
        reply(true)
    }
}
