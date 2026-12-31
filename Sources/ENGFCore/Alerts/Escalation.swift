import Foundation


public struct PatternOffense: Sendable, Hashable, Identifiable {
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

public struct EscalationPolicy: Sendable, Hashable {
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

public struct OffenseLedger: Sendable {
    public private(set) var policy: EscalationPolicy
    public private(set) var offenses: [String: PatternOffense] = [:]

    static let capacity = 5_000

    public init(policy: EscalationPolicy = EscalationPolicy()) { self.init(policy: policy, offenses: [:]) }

    init(policy: EscalationPolicy, offenses: [String: PatternOffense]) { self.policy = policy; self.offenses = offenses; makeRoom() }

    public mutating func settle(at now: Date) -> Bool {
        let ahead = offenses.filter { Due.isAhead($0.value.lastSeen, now: now) }
        for (key, offense) in ahead {
            var offense = offense
            (offense.firstSeen, offense.lastSeen) = (min(offense.firstSeen, now), now)
            offenses[key] = offense
        }
        return !ahead.isEmpty
    }

    public mutating func record(_ kind: ThreatPatternKind, entity: String, first: Date, last: Date, isLasting: Bool) {
        let key = PatternOffense.key(kind: kind.rawValue, entity: entity), known = offenses[key]
        guard var answer = FindingCore.ask(.offense, {
            $0.offense(known); $0.time(first); $0.time(last); $0.flag(isLasting)
        }) else { return }
        offenses[key] = PatternOffense(kind: kind.rawValue, entity: entity, count: Int(answer.number(Int64.self)), floorProtected: answer.flag(),
                                       firstSeen: known?.firstSeen ?? last, lastSeen: answer.time())
        makeRoom(keeping: key)
    }

    private mutating func makeRoom(keeping key: String? = nil) {
        guard offenses.count > Self.capacity else { return }
        let others = offenses.filter { $0.key != key }.sorted { ($0.value.floorProtected ? 1 : 0, $0.value.lastSeen) < ($1.value.floorProtected ? 1 : 0, $1.value.lastSeen) }
        for (old, _) in others.prefix(offenses.count - Self.capacity) { offenses[old] = nil }
    }

    public func response(to kind: ThreatPatternKind, entity: String, base: TimeInterval, at now: Date) -> (tier: Int, seconds: TimeInterval) {
        guard var answer = FindingCore.ask(.response, {
            $0.seconds(policy.lookback); $0.number(policy.escalationFactor.bitPattern); $0.seconds(policy.maxTtlSeconds)
            $0.offense(offenses[PatternOffense.key(kind: kind.rawValue, entity: entity)]); $0.seconds(base); $0.time(now)
        }) else { return (0, base) }
        return (Int(answer.number(Int64.self)), answer.double())
    }

    @discardableResult
    public mutating func prune(before cutoff: Date) -> Int {
        let before = offenses.count
        offenses = offenses.filter { $0.value.lastSeen >= cutoff }
        return before - offenses.count
    }
}

private extension RuleWire {
    mutating func offense(_ offense: PatternOffense?) {
        optional(offense) { $0.number(Int64($1.count)); $0.flag($1.floorProtected); $0.time($1.lastSeen) }
    }

    mutating func seconds(_ value: TimeInterval) { number(value.bitPattern) }
}
