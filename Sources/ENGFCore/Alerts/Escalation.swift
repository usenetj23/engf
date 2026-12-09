import Foundation


public struct PatternOffense: Codable, Sendable, Hashable, Identifiable {
    public var kind: String
    public var entity: String
    public var count: Int
    public var floorProtected: Bool
    public var firstSeen: Date
    public var lastSeen: Date

    public var id: String { Self.key(kind: kind, entity: entity) }

    public static func key(kind: String, entity: String) -> String { "\(kind)|\(entity)" }

    public init(kind: String, entity: String, count: Int = 1, floorProtected: Bool = false,
                firstSeen: Date, lastSeen: Date) {
        self.kind = kind
        self.entity = entity
        self.count = count
        self.floorProtected = floorProtected
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }
}

public struct EscalationPolicy: Codable, Sendable, Hashable {
    public var lookback: TimeInterval
    public var escalationFactor: Double
    public var maxTtlSeconds: TimeInterval

    public init(lookback: TimeInterval = 7 * 86_400,
                escalationFactor: Double = 2,
                maxTtlSeconds: TimeInterval = 7 * 86_400) {
        self.lookback = lookback
        self.escalationFactor = escalationFactor
        self.maxTtlSeconds = maxTtlSeconds
    }
}

public struct OffenseLedger: Codable, Sendable {
    public private(set) var policy: EscalationPolicy
    public private(set) var offenses: [String: PatternOffense] = [:]

    public init(policy: EscalationPolicy = EscalationPolicy()) {
        self.policy = policy
    }

    private enum CodingKeys: String, CodingKey { case policy, offenses }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        policy = try c.decodeIfPresent(EscalationPolicy.self, forKey: .policy) ?? EscalationPolicy()
        offenses = try c.decodeIfPresent([String: PatternOffense].self, forKey: .offenses) ?? [:]
    }

    @discardableResult
    public mutating func record(_ pattern: ThreatPattern, floorProtected: Bool, at date: Date) -> PatternOffense {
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

    public func tier(kind: String, entity: String, at now: Date) -> Int {
        guard let o = offenses[PatternOffense.key(kind: kind, entity: entity)] else { return 0 }
        let age = now.timeIntervalSince(o.lastSeen)
        guard age < policy.lookback else { return 0 }
        let stepped = age >= policy.lookback / 2 && !o.floorProtected ? o.count - 1 : o.count
        return max(o.floorProtected ? 1 : 0, stepped)
    }

    public func ttl(baseTtl: TimeInterval, tier: Int) -> TimeInterval {
        guard tier > 0 else { return 0 }
        let factor = pow(policy.escalationFactor, Double(tier - 1))
        return min(policy.maxTtlSeconds, max(baseTtl, baseTtl * factor))
    }

    @discardableResult
    public mutating func prune(before cutoff: Date) -> Int {
        let before = offenses.count
        offenses = offenses.filter { $0.value.lastSeen >= cutoff }
        return before - offenses.count
    }

    public var sortedOffenses: [PatternOffense] {
        offenses.values.sorted { ($0.lastSeen, $0.count) > ($1.lastSeen, $1.count) }
    }
}