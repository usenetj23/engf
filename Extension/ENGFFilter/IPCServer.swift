@preconcurrency import Foundation
import ENGFCore
import os

final class IPCServer: NSObject, NSXPCListenerDelegate, FilterProviderXPC, @unchecked Sendable {
    static let shared = IPCServer()
    private let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "ipc")
    private let queue = DispatchQueue(label: FilterIPC.extensionBundleID + ".ipc")
    private var listener: NSXPCListener?
    private var connection: NSXPCConnection? {
        didSet { clientLock.withLock { clientConnected = connection != nil } }
    }
    private let clientLock = NSLock()
    private var clientConnected = false
    private var buffer: [FilterIPC.Event] = []
    private var flushScheduled = false
    private static let bufferLimit = 5_000

    let control = FilterControlInbox()
    let blocklists = BlocklistContentStore(directory: FilterDataProvider.storageDirectory?.appendingPathComponent("blocklists", isDirectory: true))
    let countries = CountryDatabaseStore(directory: FilterDataProvider.storageDirectory)
    let dns = IPCServer.restoredDNSEngine()
    private static var dnsSettingsURL: URL? { FilterDataProvider.storageDirectory?.appendingPathComponent("dns.json") }

    private static func restoredDNSEngine() -> DNSProxyEngine {
        let engine = DNSProxyEngine()
        if let url = dnsSettingsURL, let data = try? Data(contentsOf: url), let saved = DNSProxySettings(data: data) {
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
        }
        newConnection.resume()
        return true
    }

    private func dropConnection(_ token: ObjectIdentifier) {
        if let current = connection, ObjectIdentifier(current) == token { connection = nil }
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
        guard let connection, !buffer.isEmpty, let data = FilterIPC.encode(buffer) else { return }
        guard let app = connection.remoteObjectProxyWithErrorHandler({ [log] error in
            log.error("deliver failed: \(error.localizedDescription, privacy: .public)")
        }) as? FilterAppXPC else { return }
        buffer.removeAll(keepingCapacity: true)
        app.deliver(events: data)
    }


    func register(reply: @escaping @Sendable (Bool) -> Void) {
        reply(isEnabled?() ?? true)
        queue.async { [self] in
            buffer.append(contentsOf: (waitingAlerts?() ?? []).map { .alert($0) })
            flush()
        }
    }

    func apply(configuration: Data, reply: @escaping @Sendable (Bool) -> Void) {
        guard let update = FilterIPC.decode(ConfigurationUpdate.self, from: configuration) else { reply(false); return }
        guard let config = blocklists.merge(update) else {
            log.error("configuration refers to a blocklist this extension does not have; asking for every list")
            reply(false)
            return
        }
        control.receive(config)
        if let url = Self.digestURL { try? Data(ConfigurationWatch.digest(of: configuration).utf8).write(to: url, options: .atomic) }
        reply(true)
    }

    private static var digestURL: URL? { FilterDataProvider.storageDirectory?.appendingPathComponent("configuration.digest") }

    func configurationDigest(reply: @escaping @Sendable (String) -> Void) {
        reply(Self.digestURL.flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? "")
    }

    func setEnabled(_ enabled: Bool, reply: @escaping @Sendable (Bool) -> Void) {
        control.receive(enabled: enabled)
        reply(true)
    }

    func countryDatabaseEpoch(reply: @escaping @Sendable (Double) -> Void) {
        reply(countries.buildDate?.timeIntervalSince1970 ?? 0)
    }

    func updateCountryDatabase(_ data: Data, reply: @escaping @Sendable (Bool) -> Void) {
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
        if let url = Self.dnsSettingsURL { try? data.write(to: url, options: .atomic) }
        reply(true)
    }

    func resolve(alertID: String, allow: Bool, origin: String) {
        guard let id = UUID(uuidString: alertID) else { return }
        onResolve?(id, allow, AlertDecision.Origin(rawValue: origin) ?? .user)
    }
}
