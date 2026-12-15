import Foundation



public enum ThreatPatternKind: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case portScan
    case synFlood
    case icmpFlood
    case connectionBurst
    case bruteForce
    case exfiltrationBurst

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .portScan: "Port scan"
        case .synFlood: "SYN flood"
        case .icmpFlood: "ICMP flood"
        case .connectionBurst: "Connection burst"
        case .bruteForce: "Brute force"
        case .exfiltrationBurst: "Exfiltration burst"
        }
    }

    public var isDetectableFromFlows: Bool {
        switch self {
        case .portScan, .connectionBurst, .bruteForce, .exfiltrationBurst: true
        case .synFlood, .icmpFlood: false
        }
    }
}


public struct ThreatPattern: Sendable, Codable, Hashable, Identifiable {
    public var kind: ThreatPatternKind
    public var entity: String
    public var detail: String
    public var firstSeen: Date
    public var lastSeen: Date
    public var occurrences: Int
    public var isInbound: Bool? = nil
    public var servicePort: UInt16? = nil

    public var id: String { "\(kind.rawValue)|\(entity)" }

    public init(kind: ThreatPatternKind, entity: String, detail: String,
                firstSeen: Date, lastSeen: Date, occurrences: Int) {
        self.kind = kind
        self.entity = entity
        self.detail = detail
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
        self.occurrences = occurrences
    }
}


public struct PatternFeed: Sendable, Codable, Hashable {
    public var ip: String
    public var servicePort: UInt16
    public var bytes: UInt64
    public var direction: TrafficDirection
    public var timestamp: Date
    public var count: Int
    public var isLocalPeer: Bool

    public init(ip: String, servicePort: UInt16,
                bytes: UInt64, direction: TrafficDirection, timestamp: Date, count: Int = 1,
                isLocalPeer: Bool = false) {
        self.ip = ip
        self.servicePort = servicePort
        self.bytes = bytes
        self.direction = direction
        self.timestamp = timestamp
        self.count = max(0, count)
        self.isLocalPeer = isLocalPeer
    }

    public init(_ connection: Connection) {
        self.init(ip: connection.endpoint.ip,
                  servicePort: connection.servicePort,
                  bytes: connection.bytesSent,
                  direction: connection.direction,
                  timestamp: connection.lastSeen,
                  isLocalPeer: PatternFeed.isLocal(connection.endpoint))
    }

    static func isLocal(_ endpoint: Endpoint) -> Bool {
        endpoint.onLocalSubnet == true || IPAddress(endpoint.ip)?.isLocalNetwork == true
    }
}


public struct PatternFeedCursor: Sendable, Hashable {
    public var count: Int
    public var bytesSent: UInt64

    public init(count: Int, bytesSent: UInt64) {
        self.count = count
        self.bytesSent = bytesSent
    }

    public static func delta(for connection: Connection, previous: PatternFeedCursor?,
                             window: TimeInterval) -> (feed: PatternFeed?, cursor: PatternFeedCursor) {
        let cursor = PatternFeedCursor(count: connection.connectionCount, bytesSent: connection.bytesSent)
        let count: Int
        let bytes: UInt64
        if let previous {
            guard connection.connectionCount >= previous.count, connection.bytesSent >= previous.bytesSent else {
                return (nil, cursor)
            }
            count = connection.connectionCount - previous.count
            bytes = connection.bytesSent - previous.bytesSent
        } else if connection.lastSeen.timeIntervalSince(connection.firstSeen) <= window {
            count = max(1, connection.connectionCount)
            bytes = connection.bytesSent
        } else {
            count = 1
            bytes = 0
        }
        guard count > 0 || bytes > 0 else { return (nil, cursor) }
        let feed = PatternFeed(ip: connection.endpoint.ip, servicePort: connection.servicePort, bytes: bytes,
                               direction: connection.direction, timestamp: connection.lastSeen, count: count,
                               isLocalPeer: PatternFeed.isLocal(connection.endpoint))
        return (feed, cursor)
    }
}


public enum AttackPatternGuard {
    public static func isProtected(entity: String) -> Bool {
        let trimmed = entity.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return true }
        if SecurityAlertEngine.beaconWhitelist.contains(trimmed) { return true }
        if let address = IPAddress(trimmed), address.isLocalNetwork { return true }
        return false
    }

    public static func isWellKnownService(_ address: String) -> Bool {
        SecurityAlertEngine.beaconWhitelist.contains(address)
    }

    public static func shouldFeed(_ connection: Connection) -> Bool {
        let endpoint = connection.endpoint
        if connection.direction == .incoming {
            guard endpoint.transport == .tcp, let address = IPAddress(endpoint.ip) else { return false }
            return !address.isLoopback && !address.isMulticast
        }
        if endpoint.geo?.isLocal == true || endpoint.onLocalSubnet == true { return false }
        if connection.isDenied { return false }
        if SecurityAlertEngine.resolverPorts.contains(endpoint.port) { return false }
        return !isProtected(entity: endpoint.ip)
    }
}


struct PatternEventWindow: Sendable {
    let window: TimeInterval
    let maxStored: Int
    private(set) var events: [PatternFeed] = []

    init(window: TimeInterval, maxStored: Int) {
        self.window = window
        self.maxStored = maxStored
    }

    mutating func record(_ feed: PatternFeed, now: Date) {
        events.append(feed)
        prune(now: now)
        if events.count > maxStored {
            events.removeFirst(events.count - maxStored)
        }
    }

    mutating func prune(now: Date) {
        let cutoff = now.addingTimeInterval(-window)
        events.removeAll { $0.timestamp < cutoff }
    }

    mutating func clear() {
        events.removeAll()
    }
}


public struct PortScanDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    public static let defaultMinDistinctPorts = 12
    public static let defaultMaxStoredEvents = 4_096

    public let window: TimeInterval
    public let minDistinctPorts: Int
    public let systemPortWeight: Int
    private var events: PatternEventWindow

    public static let inboundThreshold = 10
    public static let inboundSystemPortWeight = 3

    public init(window: TimeInterval = PortScanDetector.defaultWindow,
                minDistinctPorts: Int = PortScanDetector.defaultMinDistinctPorts,
                maxStoredEvents: Int = PortScanDetector.defaultMaxStoredEvents,
                systemPortWeight: Int = 1) {
        self.window = window
        self.minDistinctPorts = minDistinctPorts
        self.systemPortWeight = systemPortWeight
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    public mutating func observe(ip: String, servicePort: UInt16, now: Date, count: Int = 1) -> ThreatPattern? {
        guard count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: servicePort, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.timestamp <= now }
        let ports = Set(mine.map(\.servicePort))
        guard ports.reduce(0, { $0 + ($1 < 1_024 ? systemPortWeight : 1) }) >= minDistinctPorts else { return nil }
        return ThreatPattern(
            kind: .portScan,
            entity: ip,
            detail: "\(ports.count) distinct destination ports probed from \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: ports.count)
    }

    public mutating func reset() {
        events.clear()
    }
}

public struct ConnectionBurstDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    public static let defaultMinConnections = 100
    public static let defaultMaxStoredEvents = 4_096

    public let window: TimeInterval
    public let minConnections: Int
    private var events: PatternEventWindow

    public init(window: TimeInterval = ConnectionBurstDetector.defaultWindow,
                minConnections: Int = ConnectionBurstDetector.defaultMinConnections,
                maxStoredEvents: Int = ConnectionBurstDetector.defaultMaxStoredEvents) {
        self.window = window
        self.minConnections = minConnections
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    public mutating func observe(ip: String, now: Date, count: Int = 1) -> ThreatPattern? {
        guard count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: 0, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.timestamp <= now }
        let total = mine.reduce(0) { $0 + $1.count }
        guard total >= minConnections else { return nil }
        return ThreatPattern(
            kind: .connectionBurst,
            entity: ip,
            detail: "\(total) connections from \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: total)
    }

    public mutating func reset() {
        events.clear()
    }
}

public struct BruteForceDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    public static let defaultMinAttempts = 20
    public static let defaultMaxStoredEvents = 4_096
    public static let defaultPorts: Set<UInt16> = [22, 23, 3_389, 5_432, 3_306, 1_433]
    public static let sshPort: UInt16 = 22

    public static let inboundPorts: Set<UInt16> = defaultPorts.union([5_900])

    public let window: TimeInterval
    public let ports: Set<UInt16>
    public let minAttempts: Int
    private var events: PatternEventWindow

    public init(window: TimeInterval = BruteForceDetector.defaultWindow,
                ports: Set<UInt16> = BruteForceDetector.defaultPorts,
                minAttempts: Int = BruteForceDetector.defaultMinAttempts,
                maxStoredEvents: Int = BruteForceDetector.defaultMaxStoredEvents) {
        self.window = window
        self.ports = ports
        self.minAttempts = minAttempts
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    public mutating func observe(ip: String, servicePort: UInt16, now: Date, count: Int = 1) -> ThreatPattern? {
        guard ports.contains(servicePort), count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: servicePort, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.servicePort == servicePort && $0.timestamp <= now }
        let total = mine.reduce(0) { $0 + $1.count }
        guard total >= minAttempts else { return nil }
        var pattern = ThreatPattern(
            kind: .bruteForce,
            entity: ip,
            detail: "\(total) connection attempts to port \(servicePort) with \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: total)
        pattern.servicePort = servicePort
        return pattern
    }

    public mutating func reset() {
        events.clear()
    }
}

public struct ExfiltrationDetector: Sendable {
    public static let defaultWindow: TimeInterval = 60
    public static let defaultMinBytes: UInt64 = 200 * 1_024 * 1_024
    public static let defaultMaxStoredEvents = 4_096

    public let window: TimeInterval
    public let minBytes: UInt64
    private var events: PatternEventWindow

    public init(window: TimeInterval = ExfiltrationDetector.defaultWindow,
                minBytes: UInt64 = ExfiltrationDetector.defaultMinBytes,
                maxStoredEvents: Int = ExfiltrationDetector.defaultMaxStoredEvents) {
        self.window = window
        self.minBytes = minBytes
        self.events = PatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    public mutating func observe(ip: String, bytes: UInt64, direction: TrafficDirection, now: Date) -> ThreatPattern? {
        guard direction == .outgoing, bytes > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: 0, bytes: bytes,
                               direction: direction, timestamp: now)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.direction == .outgoing && $0.timestamp <= now }
        let total = mine.reduce(UInt64(0)) { $0 &+ $1.bytes }
        guard total >= minBytes else { return nil }
        return ThreatPattern(
            kind: .exfiltrationBurst,
            entity: ip,
            detail: "\(Self.formatBytes(total)) sent from \(ip) across \(mine.count) outbound events within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: mine.count)
    }

    public mutating func reset() {
        events.clear()
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        let mb = Double(bytes) / (1_024 * 1_024)
        return mb >= 100 ? String(format: "%.0f MB", mb) : String(format: "%.1f MB", mb)
    }
}


public struct AutoBlockPolicy: Sendable, Codable, Hashable {
    public var enabled: Bool
    public var ttlSeconds: TimeInterval
    public var maxRules: Int
    public var minOccurrences: Int

    public init(enabled: Bool = true,
                ttlSeconds: TimeInterval = 900,
                maxRules: Int = 256,
                minOccurrences: Int = 3) {
        self.enabled = enabled
        self.ttlSeconds = ttlSeconds
        self.maxRules = maxRules
        self.minOccurrences = minOccurrences
    }
}

public struct AutoBlockRule: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var entity: String
    public var reason: String
    public var patternKind: ThreatPatternKind
    public var createdAt: Date
    public var expiresAt: Date
    public var tier: Int = 1

    private enum CodingKeys: String, CodingKey {
        case id, entity, reason, patternKind, createdAt, expiresAt, tier
    }

    public init(id: UUID = UUID(), entity: String, reason: String,
                patternKind: ThreatPatternKind, createdAt: Date, expiresAt: Date, tier: Int = 1) {
        self.id = id
        self.entity = entity
        self.reason = reason
        self.patternKind = patternKind
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.tier = tier
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        entity = try c.decode(String.self, forKey: .entity)
        reason = try c.decode(String.self, forKey: .reason)
        patternKind = try c.decode(ThreatPatternKind.self, forKey: .patternKind)
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        expiresAt = try c.decode(Date.self, forKey: .expiresAt)
        tier = try c.decodeIfPresent(Int.self, forKey: .tier) ?? 1
    }

    public func isExpired(at date: Date) -> Bool {
        date >= expiresAt
    }
}

public struct AutoBlockSet: Sendable, Codable {
    public private(set) var rules: [AutoBlockRule]
    private(set) var occurrenceCounts: [UUID: Int] = [:]

    public init(rules: [AutoBlockRule] = []) {
        self.rules = rules
        var counts: [UUID: Int] = [:]
        for rule in rules { counts[rule.id, default: 0] += 1 }
        self.occurrenceCounts = counts
    }

    public func occurrenceCount(of rule: AutoBlockRule) -> Int {
        occurrenceCounts[rule.id] ?? 1
    }

    @discardableResult
    public mutating func add(_ rule: AutoBlockRule, now: Date, policy: AutoBlockPolicy) -> Bool {
        if let idx = rules.firstIndex(where: {
            $0.entity == rule.entity
                && $0.patternKind == rule.patternKind
                && !$0.isExpired(at: now)
        }) {
            rules[idx].expiresAt = now.addingTimeInterval(policy.ttlSeconds)
            occurrenceCounts[rules[idx].id, default: 1] += 1
            return false
        }
        rules.append(rule)
        if occurrenceCounts[rule.id] == nil { occurrenceCounts[rule.id] = 1 }
        enforceCap(policy: policy, now: now)
        return true
    }

    public mutating func prune(now: Date) {
        let expiredIDs = Set(rules.filter { $0.isExpired(at: now) }.map(\.id))
        rules.removeAll { expiredIDs.contains($0.id) }
        for id in expiredIDs { occurrenceCounts[id] = nil }
    }

    mutating func enforceCap(policy: AutoBlockPolicy, now: Date) {
        guard policy.maxRules >= 0, rules.count > policy.maxRules else { return }
        var excess = rules.count - policy.maxRules
        let byAge = rules.sorted { $0.createdAt < $1.createdAt }
        var dropped = Set<UUID>()
        for rule in byAge {
            guard excess > 0 else { break }
            if rule.isExpired(at: now) {
                dropped.insert(rule.id)
                excess -= 1
            }
        }
        for rule in byAge {
            guard excess > 0 else { break }
            if !rule.isExpired(at: now), !dropped.contains(rule.id) {
                dropped.insert(rule.id)
                excess -= 1
            }
        }
        guard !dropped.isEmpty else { return }
        rules.removeAll { dropped.contains($0.id) }
        for id in dropped { occurrenceCounts[id] = nil }
    }
}


public struct PatternEngine: Sendable {
    public let policy: AutoBlockPolicy
    public let enabledKinds: Set<ThreatPatternKind>
    public let window: TimeInterval

    private var portScan: PortScanDetector
    private var burst: ConnectionBurstDetector
    private var bruteForce: BruteForceDetector
    private var exfiltration: ExfiltrationDetector
    private var inboundScan: PortScanDetector
    private var inboundBruteForce: BruteForceDetector

    public private(set) var confirmedPatterns: [ThreatPattern] = []

    public mutating func forgetConnectionBursts() -> Int {
        let before = confirmedPatterns.count
        confirmedPatterns.removeAll { $0.kind == .connectionBurst }
        return before - confirmedPatterns.count
    }

    public init(policy: AutoBlockPolicy = AutoBlockPolicy(),
                window: TimeInterval = PortScanDetector.defaultWindow,
                minDistinctPorts: Int = PortScanDetector.defaultMinDistinctPorts,
                minConnections: Int = ConnectionBurstDetector.defaultMinConnections,
                bruteForcePorts: Set<UInt16> = BruteForceDetector.defaultPorts,
                minAttempts: Int = BruteForceDetector.defaultMinAttempts,
                minOutboundBytes: UInt64 = ExfiltrationDetector.defaultMinBytes,
                enabledKinds: Set<ThreatPatternKind> = Set(ThreatPatternKind.allCases)) {
        self.policy = policy
        self.enabledKinds = enabledKinds
        self.window = window
        self.portScan = PortScanDetector(window: window, minDistinctPorts: minDistinctPorts)
        self.burst = ConnectionBurstDetector(window: window, minConnections: minConnections)
        self.bruteForce = BruteForceDetector(window: window, ports: bruteForcePorts, minAttempts: minAttempts)
        self.exfiltration = ExfiltrationDetector(window: window, minBytes: minOutboundBytes)
        self.inboundScan = PortScanDetector(window: window, minDistinctPorts: PortScanDetector.inboundThreshold,
                                            systemPortWeight: PortScanDetector.inboundSystemPortWeight)
        self.inboundBruteForce = BruteForceDetector(window: window, ports: BruteForceDetector.inboundPorts, minAttempts: minAttempts)
    }

    public mutating func observe(_ feed: PatternFeed) -> [ThreatPattern] {
        var candidates: [ThreatPattern] = []
        let isInbound = feed.direction == .incoming
        if enabledKinds.contains(.portScan),
           var p = isInbound ? inboundScan.observe(ip: feed.ip, servicePort: feed.servicePort, now: feed.timestamp, count: feed.count)
                             : portScan.observe(ip: feed.ip, servicePort: feed.servicePort, now: feed.timestamp, count: feed.count) {
            if isInbound { p.isInbound = true }
            candidates.append(p)
        }
        if enabledKinds.contains(.bruteForce),
           var p = isInbound ? inboundBruteForce.observe(ip: feed.ip, servicePort: feed.servicePort, now: feed.timestamp, count: feed.count)
                             : bruteForce.observe(ip: feed.ip, servicePort: feed.servicePort, now: feed.timestamp, count: feed.count) {
            if isInbound { p.isInbound = true }
            candidates.append(p)
        }
        if enabledKinds.contains(.connectionBurst), !(isInbound && feed.isLocalPeer),
           let p = burst.observe(ip: feed.ip, now: feed.timestamp, count: feed.count) {
            candidates.append(p)
        }
        if enabledKinds.contains(.exfiltrationBurst),
           let p = exfiltration.observe(ip: feed.ip, bytes: feed.bytes, direction: feed.direction, now: feed.timestamp) {
            candidates.append(p)
        }

        var newly: [ThreatPattern] = []
        for pattern in candidates {
            guard pattern.occurrences >= policy.minOccurrences else { continue }
            if let idx = confirmedPatterns.firstIndex(where: { $0.kind == pattern.kind && $0.entity == pattern.entity && $0.isInbound == pattern.isInbound
                                                               && (pattern.kind != .bruteForce || $0.servicePort == pattern.servicePort) }) {
                confirmedPatterns[idx] = pattern
                continue
            }
            confirmedPatterns.append(pattern)
            newly.append(pattern)
        }
        return newly
    }

    public func autoBlockCandidates(now: Date) -> [AutoBlockRule] {
        guard policy.enabled else { return [] }
        return confirmedPatterns.filter { !Self.isReportOnly($0) }.map { pattern in
            AutoBlockRule(entity: pattern.entity,
                          reason: "\(pattern.kind.title) on \(pattern.entity): \(pattern.detail)",
                          patternKind: pattern.kind,
                          createdAt: now,
                          expiresAt: now.addingTimeInterval(policy.ttlSeconds))
        }
    }

    static func isReportOnly(_ pattern: ThreatPattern) -> Bool {
        guard pattern.isInbound != true else { return false }
        switch pattern.kind {
        case .connectionBurst: return true
        case .bruteForce: return pattern.servicePort == BruteForceDetector.sshPort
        default: return false
        }
    }

    public mutating func reset() {
        portScan.reset()
        burst.reset()
        bruteForce.reset()
        exfiltration.reset()
        inboundScan.reset()
        inboundBruteForce.reset()
        confirmedPatterns = []
    }
}