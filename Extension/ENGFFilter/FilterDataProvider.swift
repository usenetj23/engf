import Foundation
@preconcurrency import NetworkExtension
import Network
import ENGFCore
import os

final class FilterDataProvider: NEFilterDataProvider, @unchecked Sendable {
    private let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "filter")
    private let resolver = AppIdentityResolver()
    private let interfaces = InterfaceResolver()
    private let lock = NSLock()
    private var engine = RuleEngine(FilterConfiguration())
    private var enabled = true

    private struct Held {
        var flow: NEFilterSocketFlow
        var connection: Connection
        var alert: PendingAlert
        var pausedOnData: Bool
        var evidence: String??
        var requiresAllow: Bool
    }

    private struct Lookups {
        var scope: String?
        var queries: [UInt16: String] = [:]
    }

    private var held: [UUID: Held] = [:]
    private var tracked: [UUID: Connection] = [:]
    private var openFlows: [UUID: NEFilterSocketFlow] = [:]
    private var sniffing: [UUID: (connection: Connection, reads: Int, name: ServerNameReader)] = [:]
    private static let maxSniffReads = 4
    private static let firstSniffBytes = 5
    private var counters: [UUID: (received: UInt64, sent: UInt64)] = [:]
    private var undecided: Set<UUID> = []
    private var lookups: [UUID: Lookups] = [:]
    private var names = HostNameCache()
    private static let active = OSAllocatedUnfairLock<FilterDataProvider?>(uncheckedState: nil)
    private var udpPeers = RecentUDPPeers()
    private var scheduleTimer: DispatchSourceTimer?
    private var schedulesCheckedAt = Date()
    private static let scheduleCheckSeconds = 5

    private static let maxQueriesPerFlow = 64
    private static let systemResolverPath = "/usr/sbin/mDNSResponder"

    private static let countryLookup: @Sendable (String) -> String? = { IPCServer.shared.countries.countryCode(ip: $0) }

    static func noteSystemLookup(reply: Data) {
        guard let answer = DNSMessage.answers(in: reply), let provider = active.withLockUnchecked({ $0 }) else { return }
        provider.lock.withLock { provider.names.record(name: answer.name, addresses: answer.addresses, at: Date(), scope: nil) }
    }


    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        Self.active.withLockUnchecked { $0 = self }
        if var saved = Self.loadConfiguration() {
            if let pause = saved.pause, !pause.isCurrent(at: Date()) { saved.pause = nil }
            engine = RuleEngine(IPCServer.shared.blocklists.fill(saved), countryLookup: Self.countryLookup)
        }
        let server = IPCServer.shared
        server.control.attach(onConfiguration: { [weak self] config in self?.apply(config) },
                              onEnabled: { [weak self] on in self?.lock.withLock { self?.enabled = on } })
        server.onResolve = { [weak self] id, allow, origin in self?.resolve(id, allow: allow, origin: origin) }
        server.isEnabled = { [weak self] in self?.lock.withLock { self?.enabled ?? true } ?? true }
        server.waitingAlerts = { [weak self] in
            guard let self else { return [] }
            return self.lock.withLock { self.held.values.map(\.alert) }.sorted { $0.createdAt < $1.createdAt }
        }

        watchSchedules()

        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        nonisolated(unsafe) let done = completionHandler
        apply(settings) { [log] error in
            if let error { log.error("apply settings failed: \(error.localizedDescription, privacy: .public)") }
            done(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.active.withLockUnchecked { $0 = nil }
        lock.withLock { scheduleTimer?.cancel(); scheduleTimer = nil }
        let pending = lock.withLock { () -> [Held] in
            let all = Array(held.values); held.removeAll(); return all
        }
        for item in pending {
            resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.allow() : NEFilterNewFlowVerdict.allow())
        }
        completionHandler()
    }

    private func apply(_ configuration: FilterConfiguration) {
        let previous = lock.withLock { engine }
        let compiled = RuleEngine(configuration, reusing: previous, countryLookup: Self.countryLookup)
        lock.withLock { engine = compiled }
        cutOpenFlows(new: compiled, old: previous)
        Self.saveConfiguration(configuration)
        let waiting = lock.withLock { held }
        let now = Date()
        for (id, item) in waiting {
            let c = item.connection
            var verdict = compiled.evaluate(ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface), now: now)
            if case .some(let evidence) = item.evidence {
                var endpoint = c.endpoint
                endpoint.host = evidence
                let other = compiled.evaluate(ConnectionRequest(app: c.app, endpoint: endpoint, direction: c.direction, interface: c.interface), now: now)
                if other.action.strictness > verdict.action.strictness { verdict = other }
            }
            if verdict.action != .ask { finish(id, verdict: verdict) }
        }
    }

    private func cutOpenFlows(new: RuleEngine, old: RuleEngine) {
        let now = Date()
        cutOpenFlows { OpenFlowCut.applies(to: $0, new: new, old: old, now: now) }
    }

    private func watchSchedules() {
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        let interval = DispatchTimeInterval.seconds(Self.scheduleCheckSeconds)
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .seconds(1))
        timer.setEventHandler { [weak self] in self?.checkSchedules() }
        lock.withLock { scheduleTimer?.cancel(); scheduleTimer = timer; schedulesCheckedAt = Date() }
        timer.resume()
    }

    private func checkSchedules() {
        let now = Date()
        let (current, since) = lock.withLock { () -> (RuleEngine, Date) in
            let since = schedulesCheckedAt
            schedulesCheckedAt = now
            return (engine, since)
        }
        guard current.openSchedules(at: since) != current.openSchedules(at: now) else { return }
        cutOpenFlows { OpenFlowCut.applies(to: $0, engine: current, since: since, now: now) }
    }

    private func cutOpenFlows(where applies: (ConnectionRequest) -> Bool) {
        let open = lock.withLock { openFlows.compactMap { id, flow in tracked[id].map { (flow, $0) } } }
        var count = 0
        for (flow, c) in open {
            guard applies(ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)) else { continue }
            update(flow, using: .drop(), for: .any)
            count += 1
        }
        if count > 0 { log.info("asked to end \(count) open connections for a temporary or scheduled deny") }
    }


    private enum Decision {
        case allow(Connection)
        case deny(Connection)
        case ask(Connection, PendingAlert, evidence: String??)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow, isFiltering else { return .allow() }
        guard let remote = Self.remote(of: socketFlow) else { return waitForData(flow) }
        switch decide(socketFlow, remote: remote) {
        case .allow(let connection):
            track(flow, connection)
            guard Self.isDNSLookup(socketFlow, connection) else { return letThrough(flow, connection) }
            startInspectingLookups(of: flow, by: connection.app)
            return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: Int.max,
                                                     filterOutbound: true, peekOutboundBytes: Int.max))
        case .deny(let connection):
            reportBlocked(connection)
            return .drop()
        case .ask(let connection, let alert, let evidence):
            if connection.endpoint.host == nil, connection.endpoint.isAddressUnknown {
                log.info("no address or name yet, waiting for data before asking (\(connection.endpoint.transport.rawValue, privacy: .public))")
                return waitForData(flow)
            }
            hold(socketFlow, connection, alert, pausedOnData: false, evidence: evidence)
            return .pause()
        }
    }

    private func waitForData(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        lock.withLock { _ = undecided.insert(flow.identifier) }
        return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: 1,
                                                 filterOutbound: true, peekOutboundBytes: 1))
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        if let verdict = judgeServerName(flow, offset: offset, bytes: readBytes) { return verdict }
        if let verdict = decideDeferred(flow) { return verdict }
        if let query = DNSMessage.query(in: readBytes) {
            lock.withLock {
                guard var entry = lookups[flow.identifier] else { return }
                if entry.queries.count >= Self.maxQueriesPerFlow { entry.queries.removeAll() }
                entry.queries[query.id] = query.name
                lookups[flow.identifier] = entry
            }
        }
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Int.max)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        if let verdict = decideDeferred(flow) { return verdict }
        if let answer = DNSMessage.answers(in: readBytes) {
            lock.withLock {
                guard var entry = lookups[flow.identifier], entry.queries[answer.id] == answer.name else { return }
                entry.queries[answer.id] = nil
                lookups[flow.identifier] = entry
                names.record(name: answer.name, addresses: answer.addresses, at: Date(), scope: entry.scope)
            }
        }
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Int.max)
    }

    private func shouldReadName(of connection: Connection) -> Bool {
        lock.withLock { engine.configuration.readServerNames } && connection.direction == .outgoing
            && connection.endpoint.transport == .tcp && connection.endpoint.port == 443 && connection.endpoint.host == nil
    }

    private func letThrough(_ flow: NEFilterFlow, _ connection: Connection) -> NEFilterNewFlowVerdict {
        guard shouldReadName(of: connection) else { return Self.reporting(.allow()) }
        lock.withLock { sniffing[flow.identifier] = (connection, Self.maxSniffReads, ServerNameReader()) }
        return Self.reporting(.filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0,
                                                 filterOutbound: true, peekOutboundBytes: Self.firstSniffBytes))
    }

    private func judgeServerName(_ flow: NEFilterFlow, offset: Int, bytes: Data) -> NEFilterDataVerdict? {
        guard let entry = lock.withLock({ sniffing[flow.identifier] }) else { return nil }
        var reader = entry.name
        let result = reader.read([UInt8](bytes), at: offset)
        if case .needsBytes(let needed) = result, entry.reads > 1 {
            lock.withLock { sniffing[flow.identifier] = (entry.connection, entry.reads - 1, reader) }
            return NEFilterDataVerdict(passBytes: 0, peekBytes: needed)
        }
        lock.withLock { sniffing[flow.identifier] = nil }
        var connection = entry.connection
        guard case .name(let name) = result else { return .allow() }
        let request = ConnectionRequest(app: connection.app, endpoint: connection.endpoint, direction: connection.direction,
                                        interface: connection.interface)
        guard let verdict = ServerNameSniffer.denial(of: request, named: name, engine: lock.withLock { engine }) else { return .allow() }
        let unnamedID = connection.id
        connection.endpoint.host = name
        connection.id = Connection.makeID(app: connection.app, endpoint: connection.endpoint, direction: connection.direction)
        connection.verdict = verdict
        lock.withLock { tracked[flow.identifier] = nil; openFlows[flow.identifier] = nil; counters[flow.identifier] = nil }
        IPCServer.shared.send(.closed(id: unnamedID, at: Date()))
        reportBlocked(connection)
        return .drop()
    }

    private var isFiltering: Bool {
        lock.withLock { enabled && engine.configuration.filterEnabled }
    }

    private func decideDeferred(_ flow: NEFilterFlow) -> NEFilterDataVerdict? {
        guard lock.withLock({ undecided.remove(flow.identifier) }) != nil else { return nil }
        guard let socketFlow = flow as? NEFilterSocketFlow, let remote = Self.remote(of: socketFlow) else {
            let configuration = lock.withLock { engine.configuration }
            log.error("flow has no remote address after sending data; applying the mode default")
            if configuration.lockdown { return .drop() }
            if configuration.monitorOnly { return .allow() }
            return configuration.mode == .silentAllow ? .allow() : .drop()
        }
        switch decide(socketFlow, remote: remote) {
        case .allow(let connection):
            track(flow, connection)
            guard Self.isDNSLookup(socketFlow, connection) else { return .allow() }
            startInspectingLookups(of: flow, by: connection.app)
            return nil
        case .deny(let connection):
            reportBlocked(connection)
            return .drop()
        case .ask(let connection, let alert, let evidence):
            if connection.endpoint.host == nil, connection.endpoint.isAddressUnknown {
                log.info("data arrived and the flow still has no address or name (\(connection.endpoint.transport.rawValue, privacy: .public))")
            }
            hold(socketFlow, connection, alert, pausedOnData: true, evidence: evidence)
            return .pause()
        }
    }

    private func decide(_ flow: NEFilterSocketFlow, remote: (ip: String, port: UInt16)) -> Decision {
        let currentEngine = lock.withLock { engine }
        let now = Date()
        var app = identity(of: flow)
        app.userID = Self.auditToken(of: flow).map { audit_token_to_ruid($0) }
        let pid = Self.pid(of: flow)
        app.startedByPath = pid.flatMap(ResponsibleProcess.executable(for:))
        app.script = pid.flatMap { InterpreterScript.shared.script(pid: $0, executable: app.path) }
        if currentEngine.needsResponsibleApp, let pid { app.responsible = resolver.responsibleApp(for: pid) }
        var direction: TrafficDirection = flow.direction == .inbound ? .incoming : .outgoing
        if direction == .incoming, flow.socketProtocol == IPPROTO_UDP || flow.socketProtocol == IPPROTO_ICMP || flow.socketProtocol == IPPROTO_ICMPV6, let pid,
           lock.withLock({ udpPeers.isReply(pid: pid, from: remote.ip, port: remote.port, at: now) }) {
            direction = .outgoing
        }
        let transport: TransportProtocol
        switch flow.socketProtocol {
        case IPPROTO_TCP: transport = .tcp
        case IPPROTO_UDP: transport = remote.port == 443 ? .quic : .udp
        case IPPROTO_ICMP, IPPROTO_ICMPV6: transport = .icmp
        default: transport = .udp
        }
        let claimed = flow.remoteHostname.flatMap { $0.isEmpty || IPAddress($0) != nil ? nil : $0 }
        let attribution = direction == .outgoing
            ? lock.withLock { HostAttribution.resolve(claimed: claimed, address: remote.ip, names: names, scope: app.id, at: now) }
            : HostAttribution(primary: claimed)
        let onLocalSubnet = interfaces.isOnLocalSubnet(remote.ip)
        let onLink = interfaces.isOnLinkSubnet(remote.ip)
        let interface = Self.localAddress(of: flow).flatMap { interfaces.interface(forLocalAddress: $0) }
            ?? interfaces.interface(routingTo: remote.ip)
            ?? NetworkInterface(name: "unknown", kind: .other)
        let localPort = Self.localPort(of: flow)
        func judge(_ host: String?) -> (Endpoint, Verdict) {
            let endpoint = Endpoint(host: host, ip: remote.ip, port: remote.port, transport: transport, onLocalSubnet: onLocalSubnet,
                                    localPort: localPort, onLink: onLink)
            return (endpoint, currentEngine.evaluate(ConnectionRequest(app: app, endpoint: endpoint, direction: direction, interface: interface), now: now))
        }
        var (endpoint, verdict) = judge(attribution.primary)
        if case .some(let evidence) = attribution.alternative {
            let other = judge(evidence)
            if other.1.action.strictness > verdict.action.strictness { (endpoint, verdict) = other }
        }

        var connection = Connection(app: app, endpoint: endpoint, direction: direction, interface: interface,
                                    state: transport == .tcp ? .established : .datagram, firstSeen: now,
                                    establishedAt: transport == .tcp ? now : nil, isLive: true,
                                    pid: pid, verdict: verdict)
        switch verdict.action {
        case .allow:
            return .allow(connection)
        case .deny, .pass:
            return .deny(connection)
        case .ask:
            guard IPCServer.shared.hasClient else {
                if currentEngine.requiresAllow(verdict) {
                    connection.verdict = Verdict(action: .deny, source: verdict.source,
                                                 reason: "\(verdict.reason). Blocked because eNGF was not running to ask")
                    return .deny(connection)
                }
                connection.verdict = Verdict(action: .allow, source: .modeDefault(currentEngine.configuration.mode),
                                             reason: "No rule matched. Allowed because eNGF was not running to ask")
                return .allow(connection)
            }
            let alert = PendingAlert(createdAt: now, app: app, endpoint: endpoint, direction: direction,
                                     interface: interface, pid: connection.pid)
            return .ask(connection, alert, evidence: attribution.alternative)
        }
    }

    private func hold(_ flow: NEFilterSocketFlow, _ connection: Connection, _ alert: PendingAlert, pausedOnData: Bool, evidence: String??) {
        let current = lock.withLock { engine }
        let requiresAllow = current.requiresAllow(connection.verdict)
        lock.withLock {
            held[alert.id] = Held(flow: flow, connection: connection, alert: alert, pausedOnData: pausedOnData, evidence: evidence,
                                  requiresAllow: requiresAllow)
        }
        IPCServer.shared.send(.alert(alert))
        let configuration = current.configuration
        let allow = configuration.allowUnanswered && !requiresAllow
        DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(configuration.heldSeconds)) { [weak self] in
            self?.finish(alert.id, verdict: Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision,
                                                    reason: "\(allow ? "Allowed" : "Denied") because the alert was not answered in time"))
        }
    }

    private func track(_ flow: NEFilterFlow, _ connection: Connection) {
        lock.withLock {
            tracked[flow.identifier] = connection
            openFlows[flow.identifier] = flow as? NEFilterSocketFlow
            noteSent(connection, at: Date())
        }
        IPCServer.shared.send(.opened(connection))
    }

    private func reportBlocked(_ connection: Connection) {
        var blocked = connection
        blocked.state = .blocked; blocked.isLive = false; blocked.establishedAt = nil
        IPCServer.shared.send(.opened(blocked))
    }

    private func noteSent(_ connection: Connection, at now: Date) {
        guard connection.direction == .outgoing,
              connection.endpoint.transport == .udp || connection.endpoint.transport == .quic || connection.endpoint.transport == .icmp,
              let pid = connection.pid else { return }
        udpPeers.recordSent(pid: pid, ip: connection.endpoint.ip, port: connection.endpoint.port, at: now)
    }

    private func startInspectingLookups(of flow: NEFilterFlow, by app: AppIdentity) {
        let scope = Self.isSystemResolver(app) ? nil : app.id
        lock.withLock { lookups[flow.identifier] = Lookups(scope: scope) }
    }

    private static func isDNSLookup(_ flow: NEFilterSocketFlow, _ connection: Connection) -> Bool {
        flow.socketProtocol == IPPROTO_UDP && connection.endpoint.port == 53 && connection.direction == .outgoing
    }

    private static func isSystemResolver(_ app: AppIdentity) -> Bool {
        app.path == systemResolverPath && app.signing.kind == .appleSystem
    }

    private static func reporting(_ verdict: NEFilterNewFlowVerdict) -> NEFilterNewFlowVerdict {
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = .medium
        return verdict
    }

    private func resolve(_ alertID: UUID, allow: Bool, origin: AlertDecision.Origin) {
        let (mode, requiresAllow) = lock.withLock { (engine.configuration.mode, held[alertID]?.requiresAllow == true) }
        let allow = allow && (origin == .user || !requiresAllow)
        let verdict: Verdict
        switch origin {
        case .user:
            verdict = Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: allow ? "Allowed by you" : "Denied by you")
        case .alertsOff:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "No rule matched. \(allow ? "Allowed" : "Denied") because alerts are switched off")
        case .queueFull:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "No rule matched. \(allow ? "Allowed" : "Denied") because too many alerts were waiting")
        }
        finish(alertID, verdict: verdict)
    }

    private func finish(_ alertID: UUID, verdict: Verdict) {
        guard var item = lock.withLock({ held.removeValue(forKey: alertID) }) else { return }
        IPCServer.shared.send(.alertClosed(id: alertID))
        item.connection.verdict = verdict
        if verdict.action == .deny {
            reportBlocked(item.connection)
            resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.drop() : NEFilterNewFlowVerdict.drop())
        } else {
            track(item.flow, item.connection)
            resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.allow() : letThrough(item.flow, item.connection))
        }
    }


    override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        let id = flow.identifier
        let now = Date()
        switch report.event {
        case .statistics, .flowClosed:
            let closing = report.event == .flowClosed
            if closing { lock.withLock { undecided.remove(id); lookups[id] = nil; openFlows[id] = nil; sniffing[id] = nil } }
            guard let connection = lock.withLock({ () -> Connection? in
                let connection = closing ? tracked.removeValue(forKey: id) : tracked[id]
                if let connection { noteSent(connection, at: now) }
                return connection
            }) else { return }
            let totalIn = UInt64(max(0, report.bytesInboundCount)), totalOut = UInt64(max(0, report.bytesOutboundCount))
            let last = lock.withLock { () -> (received: UInt64, sent: UInt64) in
                let previous = counters[id] ?? (0, 0)
                if closing { counters[id] = nil } else { counters[id] = (totalIn, totalOut) }
                return previous
            }
            let received = totalIn >= last.received ? totalIn - last.received : totalIn
            let sent = totalOut >= last.sent ? totalOut - last.sent : totalOut
            if received > 0 || sent > 0 {
                IPCServer.shared.send(.traffic(id: connection.id, bytesSent: sent, bytesReceived: received, at: now))
                IPCServer.shared.send(.sample(app: connection.app, bytesIn: received, bytesOut: sent, at: now))
            }
            if closing { IPCServer.shared.send(.closed(id: connection.id, at: now)) }
        default:
            break
        }
    }


    private static func remote(of flow: NEFilterSocketFlow) -> (ip: String, port: UInt16)? {
        guard case .hostPort(let host, let port)? = flow.remoteFlowEndpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)"
        case .ipv6(let a): text = "\(a)"
        case .name(let n, _): text = n
        @unknown default: return nil
        }
        let bare = text.split(separator: "%").first.map(String.init) ?? text
        guard let address = IPAddress(bare) else { return nil }
        return (address.description, port.rawValue)
    }

    private static func localPort(of flow: NEFilterSocketFlow) -> UInt16? {
        guard case .hostPort(_, let port)? = flow.localFlowEndpoint, port.rawValue != 0 else { return nil }
        return port.rawValue
    }

    private static func localAddress(of flow: NEFilterSocketFlow) -> String? {
        guard case .hostPort(let host, _)? = flow.localFlowEndpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)"
        case .ipv6(let a): text = "\(a)"
        default: return nil
        }
        return text.split(separator: "%").first.map(String.init)
    }

    private static func auditToken(of flow: NEFilterFlow) -> audit_token_t? {
        guard let token = flow.sourceProcessAuditToken ?? flow.sourceAppAuditToken, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        return token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    }

    private static func pid(of flow: NEFilterFlow) -> Int32? {
        guard let token = auditToken(of: flow) else { return nil }
        let pid = audit_token_to_pid(token)
        return pid > 0 ? pid : nil
    }

    private func identity(of flow: NEFilterFlow) -> AppIdentity {
        if let token = Self.auditToken(of: flow) {
            let pid = audit_token_to_pid(token)
            if pid == 0 { return .kernel }
            if pid > 0 { return resolver.identity(auditToken: token, fallbackName: "pid \(pid)") }
        }
        return AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")
    }


    static let storageURL: URL? = try? FileManager.default
        .url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: false)
        .appendingPathComponent(FilterIPC.extensionBundleID, isDirectory: true)

    private static let saving = OSAllocatedUnfairLock(initialState: true)
    static var savesState: Bool {
        get { saving.withLock { $0 } }
        set { saving.withLock { $0 = newValue } }
    }

    static var storageDirectory: URL? {
        guard savesState, let dir = storageURL else { return nil }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        return dir
    }

    private static let configurationName = "configuration.json"

    private static func loadConfiguration() -> FilterConfiguration? {
        guard let url = storageURL?.appendingPathComponent(configurationName), let data = try? Data(contentsOf: url) else { return nil }
        return FilterIPC.decode(FilterConfiguration.self, from: data)
    }

    private static func saveConfiguration(_ configuration: FilterConfiguration) {
        var slim = configuration
        for i in slim.blocklists.indices { slim.blocklists[i].entries = []; slim.blocklists[i].feedAuth = nil }
        guard let url = storageDirectory?.appendingPathComponent(configurationName), let data = FilterIPC.encode(slim) else { return }
        try? data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
