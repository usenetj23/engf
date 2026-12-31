import ENGFRust
import Foundation

enum AlertCore {
    private static let kinds: [SecurityAlertKind] = [.newHost, .beacon, .suspiciousPort, .cleartext, .watchlistHit, .threatHit, .dnsTunnel, .repeatedBlock,
                                                     .portScan, .uploadSpike, .dga, .mlAnomaly]
    private static let reasons: [String?] = [nil, stored("known service"), stored("AI agent to its own provider"), stored("allowed by a rule for this program and host"),
                                             stored("kernel traffic without a program behind it"), stored("Apple network quality test"),
                                             stored("Apple system service to Apple"), stored("Apple notarization upload"),
                                             stored("account sync service to an account server"), stored("sync client to its own service")]

    struct Finding {
        let kind: SecurityAlertKind
        let severity: AlertSeverity
        let connection: Connection
        let host: String
        let date: Date
        let note: UInt8
        let count: Int64
        let value: Double
        let programs: [String]

        var reason: String? { AlertCore.reasons.indices.contains(Int(note)) ? AlertCore.reasons[Int(note)] : nil }
    }

    static func findings(connections: [Connection], uploads: [String: UInt64]? = nil, badVerdicts: [(ip: String, verdict: ThreatIntelVerdict)], ignoredKinds: Set<SecurityAlertKind>,
                         ignoredHosts: Set<String>, namedRules: [UUID], now: Date) -> [Finding] {
        typealias Engine = SecurityAlertEngine
        var w = RuleWire(reserving: 1_024 + connections.count * 200)
        w.time(now)
        w.number(kinds.enumerated().reduce(UInt32(0)) { ignoredKinds.contains($1.element) ? $0 | 1 << UInt32($1.offset) : $0 })
        w.list(ignoredHosts) { $0.characters($1) }
        for ports in [Set(Engine.suspiciousPorts.keys), Set(Engine.cleartextPorts.keys)] { w.list(ports) { $0.number($1) } }
        w.list(badVerdicts) { w, bad in
            w.characters(bad.ip); w.flag(bad.verdict.status == .malicious); w.number(Int64(bad.verdict.score))
            w.flag(SharedInfrastructure.isContentDelivery(bad.verdict.detail))
        }
        w.list(namedRules) { $0.id($1) }
        let programs = w.traffic(connections, uploads: uploads) { !AlertCalibration.isOwnTraffic($0) }
        let suffixes = DomainName.installedList.withLock { $0 }
        var limits = FlowOutlierDetector.limits(most: FlowOutlierDetector.maxFlagged)
        let answer = withExtendedLifetime(suffixes) {
            engf_alerts_evaluate(w.bytes, w.bytes.count, SharedInfrastructure.cloudEdges.domains, AIProviders.known.providers, suffixes.rules,
                                 &limits, FlowOutlierDetector.contamination)
        }
        guard let answer else { return [] }
        var block = PcapBlock(answer)
        return block.list { block -> Finding? in
            let kind = Int(block.number(UInt8.self)), severity = Int(block.number(UInt8.self)), note = block.number(UInt8.self)
            let row = Int(block.number(UInt32.self)), host = Int(block.number(UInt32.self))
            let date = block.time(), count = block.number(Int64.self), value = block.double(), names = block.list { Int($0.number(UInt32.self)) }
            guard kinds.indices.contains(kind), connections.indices.contains(row), connections.indices.contains(host) else { return nil }
            return Finding(kind: kinds[kind], severity: severity == 0 ? .info : severity == 1 ? .warning : .critical, connection: connections[row],
                           host: connections[host].endpoint.displayHost, date: date, note: note, count: count, value: value,
                           programs: names.compactMap { programs.indices.contains($0) ? programs[$0] : nil })
        }.compactMap(\.self)
    }

    static func features(of c: Connection) -> [Double] {
        [Double](unsafeUninitializedCapacity: 8) { out, count in
            out.initialize(repeating: 0)
            engf_alerts_features(c.bytesSent, c.bytesReceived, Int64(c.connectionCount), c.firstSeen.timeIntervalSinceReferenceDate,
                                 c.lastSeen.timeIntervalSinceReferenceDate, c.endpoint.port, out.baseAddress!)
            count = 8
        }
    }

    static func isShared(_ address: IPAddress) -> Bool { engf_alerts_is_shared_address(address.bytes, address.bytes.count) }

    static func generated(_ name: String) -> (label: String, entropy: Double, run: Int, signs: UInt8)? {
        let bytes = RuleWire.characters(name, composed: true), suffixes = DomainName.installedList.withLock { $0 }
        var found = EngfGenerated()
        let isFound = withExtendedLifetime(suffixes) {
            engf_alerts_generated(SharedInfrastructure.cloudEdges.domains, suffixes.rules, bytes, bytes.count, &found)
        }
        guard isFound else { return nil }
        return (String(decoding: bytes[Int(found.start)...].prefix(Int(found.length)), as: UTF8.self), found.entropy, Int(found.run), found.signs)
    }
}


extension RuleWire {
    mutating func id(_ id: UUID) { withUnsafeBytes(of: id.uuid) { for part in $0 { byte(part) } } }

    mutating func traffic(_ connections: [Connection], uploads: [String: UInt64]? = nil, where isWanted: (Connection) -> Bool) -> [String] {
        var names: [String] = [], numbers: [String: UInt32] = [:], rows: [(index: Int, name: UInt32)] = []
        for (index, c) in connections.enumerated() where c.direction == .outgoing && !c.endpoint.ip.isEmpty && isWanted(c) {
            let number = numbers[c.app.name] ?? UInt32(names.count)
            if number == names.count { names.append(c.app.name); numbers[c.app.name] = number }
            rows.append((index, number))
        }
        list(names) { $0.text($1); $0.characters($1.lowercased()) }
        list(rows) { $0.number(UInt32($1.index)); $0.number($1.name); $0.connection(connections[$1.index], uploads: uploads) }
        return names
    }

    private mutating func connection(_ c: Connection, uploads: [String: UInt64]?) {
        let endpoint = c.endpoint, isDenied = c.isDenied
        var flags: UInt8 = 0
        if endpoint.geo?.isLocal == true || endpoint.onLocalSubnet == true { flags |= 1 }
        if let code = endpoint.geo?.countryCode, SecurityAlertEngine.watchlistCountries.contains(code) { flags |= 2 }
        if isDenied { flags |= 4 }
        if isDenied, case .blocklist(_, let entry) = (c.lastRefusal?.verdict ?? c.verdict).source, IPAddress(entry) != nil || CIDR(entry) != nil { flags |= 8 }
        if c.app.id == AppIdentity.kernel.id { flags |= 16 }
        byte(flags)
        switch c.app.signing.kind { case .developerID: byte(0); case .appleSystem: byte(1); case .adHoc, .unsigned: byte(2) }
        let normal = endpoint.host.map(DomainName.normalize)
        characters(endpoint.ip)
        optional(endpoint.host) { $0.characters($1) }
        optional(normal == endpoint.host ? nil : normal) { $0.characters($1) }
        raw(IPAddress(endpoint.ip)?.bytes ?? [])
        number(endpoint.port)
        switch endpoint.transport { case .tcp: byte(0); case .udp: byte(1); case .quic: byte(2); case .icmp: byte(3) }
        number(c.bytesSent); number(uploads.map { $0[c.id] ?? 0 } ?? c.bytesSent); number(c.bytesReceived); number(Int64(c.connectionCount)); number(Int64(c.attemptsRefused))
        time(c.firstSeen); time(c.lastSeen)
        if case .rule(let rule) = c.verdict.source { flag(true); id(rule) } else { flag(false) }
    }
}


final class AIProviders: @unchecked Sendable {
    static let known = AIProviders(AIWatch.registry, clients: AIWatch.knownAIClients)

    let providers: OpaquePointer?

    private init(_ registry: [AIContact], clients: Set<String>) {
        var w = RuleWire(reserving: 4_096)
        w.list(registry) { $0.list($1.domains) { $0.text($1); $0.text(DomainName.baseDomain(of: $1)) } }
        w.list(clients) { $0.characters($1) }
        providers = engf_alerts_providers_new(w.bytes, w.bytes.count)
    }

    deinit { engf_alerts_providers_free(providers) }

    func number(of host: String) -> Int? {
        var host = host
        let suffixes = DomainName.installedList.withLock { $0 }
        let number = withExtendedLifetime(suffixes) { host.withUTF8 { engf_alerts_provider(providers, suffixes.rules, $0.baseAddress, $0.count) } }
        return number == .max ? nil : Int(number)
    }

    func isClient(_ program: String) -> Bool {
        let name = RuleWire.characters(program.lowercased(), composed: true)
        return engf_alerts_is_ai_client(providers, name, name.count)
    }
}


final class CustomRuleCore: @unchecked Sendable {
    private let rules: OpaquePointer?
    private let fields: Set<CustomRuleField>
    private let readsAddresses: Bool

    init(_ rules: [(isEnabled: Bool, mode: CustomAlertRule.MatchMode, clauses: [CustomRuleClause])]) {
        let clauses = rules.flatMap(\.clauses)
        fields = Set(clauses.map(\.field))
        readsAddresses = clauses.contains { $0.op == .cidr }
        var w = RuleWire(reserving: 64 + clauses.count * 64)
        w.list(rules) { w, rule in
            w.flag(rule.isEnabled); w.flag(rule.mode == .any)
            w.list(rule.clauses) { w, clause in
                w.byte(UInt8(CustomRuleField.allCases.firstIndex(of: clause.field) ?? 0))
                w.byte(UInt8(CustomRuleOperator.allCases.firstIndex(of: clause.op) ?? 0))
                w.list(clause.values.enumerated().map { ($1, $0 < clause.upperValues.count ? clause.upperValues[$0] : nil) }) { w, value in
                    w.characters(clause.op == .domainSuffix ? DomainName.normalize(value.0) : value.0.lowercased())
                    w.optionalText(value.1)
                    w.optional(clause.op == .cidr ? CIDR(value.0) : nil) { $0.range($1) }
                }
            }
        }
        self.rules = engf_alerts_rules_new(w.bytes, w.bytes.count)
    }

    deinit { engf_alerts_rules_free(rules) }

    func first(for connection: Connection, extras: [String: String]) -> Int? {
        guard !fields.isEmpty else { return nil }
        var w = RuleWire(reserving: 128)
        for field in CustomRuleField.allCases where fields.contains(field) {
            w.list(CustomRuleValue.values(for: field, connection: connection, extras: extras)) { w, value in
                w.characters(value.trimmingCharacters(in: .whitespaces).lowercased())
                w.raw(readsAddresses ? IPAddress(value)?.bytes ?? [] : [])
            }
        }
        let place = engf_alerts_rules_first(rules, w.bytes, w.bytes.count)
        return place < 0 ? nil : Int(place)
    }
}


final class PresenceCore {
    private let presence: OpaquePointer

    init(fewestBytes: UInt64, cooldown: TimeInterval) { presence = engf_alerts_presence_new(fewestBytes, cooldown) }

    deinit { engf_alerts_presence_free(presence) }

    func record(_ window: IdleWindow, retention: TimeInterval) {
        engf_alerts_presence_record(presence, EngfIdleWindow(start: window.start.timeIntervalSinceReferenceDate, end: window.end.timeIntervalSinceReferenceDate), retention)
    }

    func prune(before date: Date) { engf_alerts_presence_prune(presence, date.timeIntervalSinceReferenceDate) }

    func reset() { engf_alerts_presence_reset(presence, nil, 0) }

    func reset(process: String) {
        let name = RuleWire.characters(process.lowercased(), composed: true)
        (name + [0]).withUnsafeBufferPointer { engf_alerts_presence_reset(presence, $0.baseAddress, name.count) }
    }

    var state: (windows: [IdleWindow], reported: Int) {
        var reported = 0
        let count = engf_alerts_presence_windows(presence, nil, 0, &reported)
        let windows = [EngfIdleWindow](unsafeUninitializedCapacity: count) { $1 = min(count, engf_alerts_presence_windows(presence, $0.baseAddress, count, nil)) }
        return (windows.map { IdleWindow(start: Date(timeIntervalSinceReferenceDate: $0.start), end: Date(timeIntervalSinceReferenceDate: $0.end)) }, reported)
    }

    struct Upload {
        let connection: Connection
        let bytesOut: UInt64
        let window: IdleWindow
        let idleSeconds: TimeInterval
        let endpoints: [String]
    }

    func uploads(in connections: [Connection], now: Date) -> [Upload] {
        guard let first = state.windows.first, let last = state.windows.last else { return [] }
        var w = RuleWire()
        _ = w.traffic(connections) { $0.lastSeen >= first.start && $0.lastSeen <= last.end }
        guard let answer = engf_alerts_presence_uploads(presence, w.bytes, w.bytes.count, now.timeIntervalSinceReferenceDate) else { return [] }
        var block = PcapBlock(answer)
        return block.list { block -> Upload? in
            let row = Int(block.number(UInt32.self)), bytes = block.number(UInt64.self), window = IdleWindow(start: block.time(), end: block.time())
            let idle = block.double(), rows = block.list { Int($0.number(UInt32.self)) }
            guard connections.indices.contains(row) else { return nil }
            return Upload(connection: connections[row], bytesOut: bytes, window: window, idleSeconds: idle,
                          endpoints: rows.compactMap { connections.indices.contains($0) ? connections[$0].endpoint.portAndProtocol : nil }.sorted())
        }.compactMap(\.self)
    }
}
