import Foundation
@preconcurrency import NetworkExtension
import Network
import ENGFCore
import os

final class DNSProxyProvider: NEDNSProxyProvider, NEAppProxyUDPFlowHandling {
    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "dns")
    private static let identities = AppIdentityResolver.shared

    private static let systemServers = OSAllocatedUnfairLock<[String]>(initialState: [])

    private var pathMonitor: NWPathMonitor?
    private var systemMonitor: SystemDNSMonitor?
    private static let running = OSAllocatedUnfairLock(initialState: false)
    static var isRunning: Bool { running.withLock { $0 } }

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        let monitor = NWPathMonitor()
        let seenFirst = OSAllocatedUnfairLock(initialState: false)
        monitor.pathUpdateHandler = { _ in
            if seenFirst.withLock({ let seen = $0; $0 = true; return seen }) { IPCServer.shared.dns.invalidateCache() }
        }
        monitor.start(queue: DispatchQueue(label: "dns.path"))
        pathMonitor = monitor
        systemMonitor = SystemDNSMonitor { system in
            Self.systemServers.withLock { $0 = system.servers }
            let count = IPCServer.shared.dns.updateNetworkDomains(system.scoped)
            Self.log.info("DNS servers of the network: \(system.servers.count, privacy: .public), domains with servers of their own: \(count, privacy: .public)")
        }
        if systemMonitor == nil { Self.log.error("the system's DNS servers cannot be read") }
        Self.running.withLock { $0 = true }
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.running.withLock { $0 = false }
        pathMonitor?.cancel()
        pathMonitor = nil
        systemMonitor = nil
        Self.systemServers.withLock { $0 = [] }
        IPCServer.shared.dns.updateNetworkDomains([])
        completionHandler()
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        flow.open(withLocalFlowEndpoint: nil) { error in
            if let error { Self.log.error("UDP lookup flow not opened: \(error.localizedDescription, privacy: .public)"); return }
            let gate = Self.gate(for: flow)
            gate.whenThereIsRoom { Self.read(flow, gate: gate) }
        }
        return true
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let flow = flow as? NEAppProxyTCPFlow, let server = Self.server(flow.remoteFlowEndpoint) else { return false }
        flow.open(withLocalFlowEndpoint: nil) { error in
            if let error { Self.log.error("TCP lookup flow not opened: \(error.localizedDescription, privacy: .public)"); return }
            let gate = Self.gate(for: flow)
            gate.whenThereIsRoom { Self.read(flow, server: server, pending: Data(), gate: gate) }
        }
        return true
    }

    private static func server(_ endpoint: Network.NWEndpoint) -> (host: String, port: UInt16)? {
        guard case .hostPort(let host, let port) = endpoint else { return nil }
        return ("\(host)", port.rawValue)
    }

    private static func answer(_ query: Data, from flow: NEAppProxyFlow, server: (host: String, port: UInt16)) async -> Data? {
        let application = flow.metaData.sourceAppSigningIdentifier, asker = asker(flow.metaData.sourceAppAuditToken)
        let isProven = asker.map { $0.signing.isVerified && $0.signing.identifier == application } ?? false
        log.debug("lookup from \(application, privacy: .public)")
        guard let (reply, source) = await IPCServer.shared.dns.answer(query, originalHost: server.host, originalPort: server.port,
                                                                            application: application, isProven: isProven) else { return nil }
        if let asker, DNSLookupFlow.isSystemResolver(asker) { FilterDataProvider.noteSystemLookup(reply: reply) }
        FilterDataProvider.noteAliases(reply: reply) {
            DNSLookupFlow.aliasScope(source: source, server: server.host, port: server.port,
                                     systemServers: systemServers.withLock { $0 }) { asker }
        }
        return reply
    }

    private static func gate(for flow: NEAppProxyFlow) -> FlowReadGate {
        FlowReadGate(total: .of(pid: auditToken(flow.metaData.sourceAppAuditToken).map(audit_token_to_pid) ?? 0))
    }

    private static func auditToken(_ token: Data?) -> audit_token_t? {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        return token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    }

    private static func asker(_ token: Data?) -> AppIdentity? {
        auditToken(token).map { identities.identity(auditToken: $0, fallbackName: "") }
    }

    private static func read(_ flow: NEAppProxyUDPFlow, gate: FlowReadGate) {
        flow.readDatagrams { datagrams, error in
            guard let datagrams, error == nil, !datagrams.isEmpty else {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            for (query, endpoint) in datagrams {
                guard let server = server(endpoint) else { continue }
                gate.begin()
                Task {
                    defer { gate.end() }
                    guard let reply = await answer(query, from: flow, server: server) else { return }
                    flow.writeDatagrams([(reply, endpoint)]) { error in
                        if let error { log.error("lookup reply not written: \(error.localizedDescription, privacy: .public)") }
                    }
                }
            }
            gate.whenThereIsRoom { read(flow, gate: gate) }
        }
    }

    private static func write(_ reply: Data, to flow: NEAppProxyTCPFlow) async {
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            flow.write(reply) { error in
                if let error { log.error("lookup reply not written: \(error.localizedDescription, privacy: .public)") }
                done.resume()
            }
        }
    }

    private static func read(_ flow: NEAppProxyTCPFlow, server: (host: String, port: UInt16), pending: Data,
                             answers: PendingAnswers = PendingAnswers(), gate: FlowReadGate) {
        flow.readData { data, error in
            guard let data, error == nil else {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            if data.isEmpty {
                flow.closeReadWithError(nil)
                if answers.finishReading() { flow.closeWriteWithError(nil) }
                return
            }
            var buffer = pending + data
            var queries: [Data] = []
            while let length = DNSStreamFraming.length(ofPrefix: buffer), buffer.count >= length + 2 {
                queries.append(Data(buffer.dropFirst(2).prefix(length)))
                buffer = Data(buffer.dropFirst(length + 2))
            }
            for query in queries {
                answers.begin()
                gate.begin()
                Task {
                    defer { gate.end() }
                    if let reply = await answer(query, from: flow, server: server) { await write(DNSStreamFraming.frame(reply), to: flow) }
                    if answers.end() { flow.closeWriteWithError(nil) }
                }
            }
            let rest = buffer
            gate.whenThereIsRoom { read(flow, server: server, pending: rest, answers: answers, gate: gate) }
        }
    }
}
