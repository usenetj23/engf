import ENGFRust
import Foundation



public enum ThreatPatternKind: String, Sendable, CaseIterable {
    case portScan
    case synFlood
    case icmpFlood
    case connectionBurst
    case bruteForce
    case exfiltrationBurst

    public var title: String { shown(storedTitle) }

    public var storedTitle: String {
        switch self {
        case .portScan: stored("Port scan")
        case .synFlood: stored("SYN flood")
        case .icmpFlood: stored("ICMP flood")
        case .connectionBurst: stored("Connection burst")
        case .bruteForce: stored("Brute force")
        case .exfiltrationBurst: stored("Exfiltration burst")
        }
    }

    public func storedReason(entity: String, detail: String) -> String {
        switch self {
        case .portScan: stored("Port scan on \(entity): \(detail)")
        case .synFlood: stored("SYN flood on \(entity): \(detail)")
        case .icmpFlood: stored("ICMP flood on \(entity): \(detail)")
        case .connectionBurst: stored("Connection burst on \(entity): \(detail)")
        case .bruteForce: stored("Brute force on \(entity): \(detail)")
        case .exfiltrationBurst: stored("Exfiltration burst on \(entity): \(detail)")
        }
    }
}


public struct ThreatPattern: Sendable, Hashable {
    public enum Response: UInt8, Sendable { case none, rule, scanner }

    public var kind: ThreatPatternKind
    public var entity: String
    public var detail: String
    public var firstSeen: Date
    public var lastSeen: Date
    public var occurrences: Int
    public var isInbound = false
    public var servicePort: UInt16?
    public var severity = AlertSeverity.warning
    public var isFresh = true
    public var response = Response.none

    public init(kind: ThreatPatternKind, entity: String, detail: String, firstSeen: Date, lastSeen: Date, occurrences: Int) {
        (self.kind, self.entity, self.detail) = (kind, entity, detail)
        (self.firstSeen, self.lastSeen, self.occurrences) = (firstSeen, lastSeen, occurrences)
    }
}

public enum AttackPatternGuard {
    public static func isProtected(entity: String) -> Bool { facts(entity).isProtected }

    public static func isWellKnownService(_ address: String) -> Bool { facts(address).isKnownService }

    private static func facts(_ address: String) -> (isProtected: Bool, isKnownService: Bool) {
        guard var answer = FindingCore.ask(.address, { $0.characters(address) }) else { return (true, true) }
        return (answer.flag(), answer.flag())
    }
}


public struct ConnectionMoves {
    let connections: ConnectionList
    let bytes: [UInt8]

    public init(_ connections: ConnectionList) {
        var names: [String] = [], numbers: [String: UInt32] = [:]
        let programs = connections.map { connection in
            let id = connection.app.id
            if let number = numbers[id] { return number }
            let number = UInt32(names.count)
            names.append(id); numbers[id] = number
            return number
        }
        var w = RuleWire(reserving: 64 + names.count * 48 + connections.count * 72)
        w.list(names) { $0.text($1) }
        w.list(zip(connections.keys, zip(programs, connections)).reversed()) { w, row in
            let (key, (program, c)) = row
            var flags: UInt8 = c.direction == .incoming ? 1 : 0
            if c.endpoint.transport == .tcp { flags |= 2 }
            if c.endpoint.geo?.isLocal == true { flags |= 4 }
            if c.endpoint.onLocalSubnet == true { flags |= 8 }
            if c.isDenied { flags |= 16 }
            if let code = c.endpoint.geo?.countryCode, SecurityAlertEngine.watchlistCountries.contains(code) { flags |= 32 }
            w.number(key); w.number(program); w.byte(flags); w.characters(c.endpoint.ip)
            w.number(c.servicePort); w.number(c.endpoint.port); w.number(Int64(c.connectionCount)); w.number(c.bytesSent)
            w.time(c.firstSeen); w.time(c.lastSeen)
        }
        (self.connections, bytes) = (connections, w.bytes)
    }

    func connection(at place: Int) -> Connection? {
        connections.indices.contains(connections.endIndex - 1 - place) ? connections[connections.endIndex - 1 - place] : nil
    }
}


public struct AutoBlockPolicy: Sendable, Hashable {
    public var enabled: Bool
    public var ttlSeconds: TimeInterval

    public init(enabled: Bool = true, ttlSeconds: TimeInterval = 900) { (self.enabled, self.ttlSeconds) = (enabled, ttlSeconds) }
}

public final class PatternEngine {
    public struct New {
        public let pattern: ThreatPattern
        public let first: Date, last: Date
        public let isLasting: Bool
    }

    public let policy: AutoBlockPolicy
    public private(set) var confirmedPatterns: [ThreatPattern] = []
    private let engine = engf_attack_new()

    public init(policy: AutoBlockPolicy = AutoBlockPolicy()) { self.policy = policy }

    deinit { engf_attack_free(engine) }

    public var connectionCount: Int { engf_attack_connections(engine) }

    public func pass(_ moves: ConnectionMoves, now: Date, isSettling: Bool = false) -> (new: [New], droppedBursts: Int) {
        let pass = EngfAttackPass(now: now.timeIntervalSinceReferenceDate, blocks: policy.enabled, block_seconds: policy.ttlSeconds, is_settling: isSettling)
        guard let answer = engf_attack_pass(engine, moves.bytes, moves.bytes.count, pass) else { return ([], 0) }
        var block = PcapBlock(answer)
        let patterns = block.list { ThreatPattern(&$0) }
        confirmedPatterns = patterns
        let new = block.list { New(pattern: patterns[$0.count()], first: $0.time(), last: $0.time(), isLasting: $0.flag()) }
        return (new, block.count())
    }

    public func skip(_ count: Int, of id: String) { engf_attack_skip(engine, ConnectionKey.of(id), Int64(count)) }

    public func forgetConnections(_ ids: [String]?) {
        if let ids { let keys = ids.map(ConnectionKey.of); engf_attack_forget_connections(engine, keys, keys.count) } else { engf_attack_forget_connections(engine, nil, 0) }
    }
}

private extension ThreatPattern {
    private static let shapes: [ThreatPatternKind] = [.portScan, .connectionBurst, .bruteForce, .exfiltrationBurst]
    private static let window = "60"

    init(_ block: inout PcapBlock) {
        let kind = Self.shapes[Int(block.number(UInt8.self))], ip = block.text()
        let first = block.time(), last = block.time(), total = block.number(UInt64.self), events = block.number(UInt64.self)
        let isInbound = block.flag(), port = block.optional { $0.number(UInt16.self) }
        let detail = switch kind {
        case .portScan: stored("\(String(total)) distinct destination ports probed from \(ip) within \(Self.window)s")
        case .bruteForce: stored("\(String(total)) connection attempts to port \(String(port ?? 0)) with \(ip) within \(Self.window)s")
        case .exfiltrationBurst: stored("\(Self.megabytes(total)) sent from \(ip) across \(String(events)) outbound events within \(Self.window)s")
        default: stored("\(String(total)) connections from \(ip) within \(Self.window)s")
        }
        self.init(kind: kind, entity: ip, detail: detail, firstSeen: first, lastSeen: last,
                  occurrences: Int(clamping: kind == .exfiltrationBurst ? events : total))
        (self.isInbound, servicePort) = (isInbound, port)
        severity = [.info, .warning, .critical][Int(block.number(UInt8.self))]
        isFresh = block.flag()
        response = Response(rawValue: block.number(UInt8.self)) ?? .none
    }

    private static func megabytes(_ bytes: UInt64) -> String {
        let mb = Double(bytes) / (1_024 * 1_024)
        return mb >= 100 ? String(format: "%.0f MB", mb) : String(format: "%.1f MB", mb)
    }
}
