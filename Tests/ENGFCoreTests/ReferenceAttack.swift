import Foundation
@testable import ENGFCore


struct ReferenceThreatPattern: Sendable, Equatable {
    var kind: ThreatPatternKind
    var entity: String
    var detail: String
    var firstSeen: Date
    var lastSeen: Date
    var occurrences: Int
    var isInbound: Bool? = nil
    var servicePort: UInt16? = nil

    var id: String { "\(kind.rawValue)|\(entity)" }
}

struct ReferenceBlockPolicy: Sendable { var enabled = true, ttlSeconds: TimeInterval = 900, minOccurrences = 3 }

struct PatternFeed: Sendable, Hashable {
    var ip: String
    var servicePort: UInt16
    var bytes: UInt64
    var direction: TrafficDirection
    var timestamp: Date
    var count: Int
    var isLocalPeer: Bool

    init(ip: String, servicePort: UInt16,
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

    init(_ connection: Connection) {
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


struct PatternFeedCursor: Sendable, Hashable {
    var count: Int
    var bytesSent: UInt64

    init(count: Int, bytesSent: UInt64) {
        self.count = count
        self.bytesSent = bytesSent
    }

    static func delta(for connection: Connection, previous: PatternFeedCursor?,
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


enum ReferencePatternGuard {
    static func isProtected(entity: String) -> Bool {
        let trimmed = entity.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return true }
        if isWellKnownService(trimmed) { return true }
        if let address = IPAddress(trimmed), address.isLocalNetwork { return true }
        return false
    }

    static func isWellKnownService(_ address: String) -> Bool {
        ReferenceSecurityAlertEngine.beaconWhitelist.contains(IPAddress(address)?.behindNAT64?.description ?? address)
    }

    static func shouldFeed(_ connection: Connection) -> Bool {
        let endpoint = connection.endpoint
        if connection.direction == .incoming {
            guard endpoint.transport == .tcp, let address = IPAddress(endpoint.ip) else { return false }
            return !address.isLoopback && !address.isMulticast
        }
        if endpoint.geo?.isLocal == true || endpoint.onLocalSubnet == true { return false }
        if connection.isDenied { return false }
        if ReferenceSecurityAlertEngine.resolverPorts.contains(endpoint.port) { return false }
        return !isProtected(entity: endpoint.ip)
    }
}

struct ReferenceBlock { var entity: String, reason: String, patternKind: ThreatPatternKind, createdAt: Date, expiresAt: Date }

struct ReferencePatternEngine: Sendable {
    let policy: ReferenceBlockPolicy
    let enabledKinds: Set<ThreatPatternKind>
    let window: TimeInterval

    private var portScan: ReferencePortScanDetector
    private var burst: ReferenceConnectionBurstDetector
    private var bruteForce: ReferenceBruteForceDetector
    private var exfiltration: ReferenceExfiltrationDetector
    private var inboundScan: ReferencePortScanDetector
    private var inboundBruteForce: ReferenceBruteForceDetector

    private(set) var confirmedPatterns: [ReferenceThreatPattern] = []

    mutating func forgetConnectionBursts() -> Int {
        let before = confirmedPatterns.count
        confirmedPatterns.removeAll { $0.kind == .connectionBurst }
        return before - confirmedPatterns.count
    }

    init(policy: ReferenceBlockPolicy = ReferenceBlockPolicy(),
                window: TimeInterval = ReferencePortScanDetector.defaultWindow,
                minDistinctPorts: Int = ReferencePortScanDetector.defaultMinDistinctPorts,
                minConnections: Int = ReferenceConnectionBurstDetector.defaultMinConnections,
                bruteForcePorts: Set<UInt16> = ReferenceBruteForceDetector.defaultPorts,
                minAttempts: Int = ReferenceBruteForceDetector.defaultMinAttempts,
                minOutboundBytes: UInt64 = ReferenceExfiltrationDetector.defaultMinBytes,
                enabledKinds: Set<ThreatPatternKind> = Set(ThreatPatternKind.allCases)) {
        self.policy = policy
        self.enabledKinds = enabledKinds
        self.window = window
        self.portScan = ReferencePortScanDetector(window: window, minDistinctPorts: minDistinctPorts)
        self.burst = ReferenceConnectionBurstDetector(window: window, minConnections: minConnections)
        self.bruteForce = ReferenceBruteForceDetector(window: window, ports: bruteForcePorts, minAttempts: minAttempts)
        self.exfiltration = ReferenceExfiltrationDetector(window: window, minBytes: minOutboundBytes)
        self.inboundScan = ReferencePortScanDetector(window: window, minDistinctPorts: ReferencePortScanDetector.inboundThreshold,
                                            systemPortWeight: ReferencePortScanDetector.inboundSystemPortWeight)
        self.inboundBruteForce = ReferenceBruteForceDetector(window: window, ports: ReferenceBruteForceDetector.inboundPorts, minAttempts: minAttempts)
    }

    mutating func observe(_ feed: PatternFeed) -> [ReferenceThreatPattern] {
        var candidates: [ReferenceThreatPattern] = []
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

        var newly: [ReferenceThreatPattern] = []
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

    func autoBlockCandidates(now: Date) -> [ReferenceBlock] {
        guard policy.enabled else { return [] }
        return confirmedPatterns.filter { !Self.isReportOnly($0) }.map { pattern in
            ReferenceBlock(entity: pattern.entity,
                          reason: pattern.kind.storedReason(entity: pattern.entity, detail: pattern.detail),
                          patternKind: pattern.kind,
                          createdAt: now,
                          expiresAt: now.addingTimeInterval(policy.ttlSeconds))
        }
    }

    static func isReportOnly(_ pattern: ReferenceThreatPattern) -> Bool {
        guard pattern.isInbound != true else { return false }
        switch pattern.kind {
        case .connectionBurst: return true
        case .bruteForce: return pattern.servicePort == ReferenceBruteForceDetector.sshPort
        default: return false
        }
    }

    mutating func reset() {
        portScan.reset()
        burst.reset()
        bruteForce.reset()
        exfiltration.reset()
        inboundScan.reset()
        inboundBruteForce.reset()
        confirmedPatterns = []
    }
}

struct ReferenceAttackPass {
    var engine = ReferencePatternEngine(policy: ReferenceBlockPolicy())
    var cursors: [String: PatternFeedCursor] = [:]

    struct Result {
        var new: [(pattern: ReferenceThreatPattern, isLasting: Bool)] = []
        var settled = 0
        var fresh: [Bool] = [], critical: [Bool] = [], blocked: [Bool] = [], scanners: [Bool] = []
    }

    mutating func pass(_ window: [Connection], known: Set<String>, now: Date, blocks: Bool, ttl: TimeInterval, isSettling: Bool) -> Result {
        var result = Result()
        cursors = cursors.filter { known.contains($0.key) }
        var newlyConfirmed: [ReferenceThreatPattern] = []
        for connection in window where ReferencePatternGuard.shouldFeed(connection) {
            let (feed, cursor) = PatternFeedCursor.delta(for: connection, previous: cursors[connection.id], window: engine.window)
            cursors[connection.id] = cursor
            if let feed { newlyConfirmed += engine.observe(feed) }
        }
        if isSettling {
            newlyConfirmed.removeAll { $0.kind == .connectionBurst }
            result.settled = engine.forgetConnectionBursts()
        }
        for pattern in newlyConfirmed {
            let critical = pattern.kind == .bruteForce || pattern.kind == .exfiltrationBurst
            let geoFloor = window.contains {
                $0.endpoint.ip == pattern.entity
                    && ReferenceSecurityAlertEngine.watchlistCountries.contains($0.endpoint.geo?.countryCode ?? "")
            }
            result.new.append((pattern, critical || geoFloor))
        }
        let confirmed = engine.confirmedPatterns, freshCutoff = now.addingTimeInterval(-86_400), blockCutoff = now.addingTimeInterval(-ttl)
        result.fresh = confirmed.map { $0.lastSeen >= freshCutoff }
        result.critical = confirmed.map { $0.kind == .bruteForce || $0.kind == .exfiltrationBurst }
        result.scanners = confirmed.map { blocks && $0.isInbound == true && $0.lastSeen >= blockCutoff }
        let fresh = Set(confirmed.filter { $0.lastSeen >= blockCutoff }.map(\.id)), listed = Set(confirmed.filter { $0.isInbound == true }.map(\.id))
        result.blocked = confirmed.map {
            blocks && !ReferencePatternEngine.isReportOnly($0) && fresh.contains($0.id) && !listed.contains($0.id)
                && !ReferencePatternGuard.isProtected(entity: $0.entity) && !["::", "0.0.0.0"].contains($0.entity)
        }
        return result
    }
}

struct ReferenceOffenseLedger {
    var policy = EscalationPolicy()
    private(set) var offenses: [String: PatternOffense] = [:]

    mutating func record(_ pattern: ReferenceThreatPattern, floorProtected: Bool, at date: Date) -> PatternOffense {
        let key = PatternOffense.key(kind: pattern.kind.rawValue, entity: pattern.entity)
        var entry = offenses[key] ?? PatternOffense(kind: pattern.kind.rawValue, entity: pattern.entity,
                                                    count: 0, floorProtected: floorProtected,
                                                    firstSeen: date, lastSeen: date)
        let sameIncident = entry.count > 0 && pattern.firstSeen <= entry.lastSeen
        if !sameIncident { entry.count += 1 }
        entry.lastSeen = max(entry.lastSeen, date)
        entry.floorProtected = entry.floorProtected || floorProtected
        offenses[key] = entry
        return entry
    }

    func tier(kind: String, entity: String, at now: Date) -> Int {
        guard let o = offenses[PatternOffense.key(kind: kind, entity: entity)] else { return 0 }
        let age = now.timeIntervalSince(o.lastSeen)
        guard age < policy.lookback else { return 0 }
        let stepped = age >= policy.lookback / 2 && !o.floorProtected ? o.count - 1 : o.count
        return max(o.floorProtected ? 1 : 0, stepped)
    }

    func ttl(baseTtl: TimeInterval, tier: Int) -> TimeInterval {
        guard tier > 0 else { return 0 }
        let factor = pow(policy.escalationFactor, Double(tier - 1))
        return min(policy.maxTtlSeconds, max(baseTtl, baseTtl * factor))
    }
}
