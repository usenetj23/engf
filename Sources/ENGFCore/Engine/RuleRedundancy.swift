import Foundation

struct Redundancy {
    private let rules: [Rule]
    private let profiles: [Profile]
    private let live: [Rule]
    private let blocked: BlocklistIndex
    private var unavailable: Set<UUID>

    init(rules: [Rule], groups: [RuleGroup], profiles: [Profile], blocked: BlocklistIndex, now: Date, unavailable: Set<UUID>,
         appGroups: [AppGroup] = []) {
        let enabledGroups = Set(groups.filter(\.isEnabled).map(\.id))
        self.rules = rules
        self.profiles = profiles
        self.live = rules.filter { $0.isEnabled && $0.action != .pass && $0.extras?.isEmpty != false && enabledGroups.contains($0.groupID) && !$0.lifetime.isExpired(at: now)
            && !RuleAnalyzer.isScheduled($0, appGroups) }
        self.blocked = blocked
        self.unavailable = unavailable
    }

    mutating func findAll() -> [UUID: UUID] {
        var result: [UUID: UUID] = [:]
        let order = live.sorted {
            let a = $0.condition.specificity, b = $1.condition.specificity
            return a != b ? a < b : $0.createdAt < $1.createdAt
        }
        for rule in order where !unavailable.contains(rule.id) {
            guard let cover = cover(for: rule) else { continue }
            result[rule.id] = cover
            unavailable.insert(rule.id)
        }
        while let orphan = order.first(where: { result[$0.id] != nil && cover(for: $0) == nil }) {
            result[orphan.id] = nil
            unavailable.remove(orphan.id)
        }
        for rule in order where result[rule.id] != nil { result[rule.id] = cover(for: rule) }
        return result
    }

    func cover(for rule: Rule) -> UUID? {
        guard rule.exceptionForBlocklistID == nil, live.contains(where: { $0.id == rule.id }) else { return nil }
        return live.first { other in
            other.id != rule.id && !unavailable.contains(other.id) && RuleAnalyzer.decidesAlike(other, rule)
                && Self.outlasts(other, rule) && appliesWherever(other, rule)
                && !interferes(between: rule, and: other) && !blocklistWouldWin(rule, other)
        }?.id
    }

    static func outlasts(_ cover: Rule, _ rule: Rule) -> Bool {
        switch (cover.lifetime, rule.lifetime) {
        case (.forever, _), (.untilRestart, .untilRestart), (.untilRestart, .untilLogout), (.untilLogout, .untilLogout): true
        case (.until(let end), .until(let ruleEnd)): end >= ruleEnd
        default: false
        }
    }

    private func appliesWherever(_ cover: Rule, _ rule: Rule) -> Bool {
        profiles.allSatisfy { !$0.enabledGroupIDs.contains(rule.groupID) || $0.enabledGroupIDs.contains(cover.groupID) }
    }

    private func interferes(between rule: Rule, and cover: Rule) -> Bool {
        live.contains { other in
            other.id != rule.id && other.action != rule.action && Self.mayOverlap(other, rule)
                && Self.ranks(rule, above: other) && Self.ranks(other, above: cover)
        }
    }

    private static func ranks(_ a: Rule, above b: Rule) -> Bool {
        if a.isPriority != b.isPriority { return a.isPriority }
        let x = a.condition.specificity, y = b.condition.specificity
        if x != y { return x > y }
        func rank(_ action: RuleAction) -> Int { action == .deny ? 2 : (action == .ask ? 1 : 0) }
        if rank(a.action) != rank(b.action) { return rank(a.action) > rank(b.action) }
        if a.createdAt != b.createdAt { return a.createdAt > b.createdAt }
        return a.id.uuidString > b.id.uuidString
    }

    private static func mayOverlap(_ a: Rule, _ b: Rule) -> Bool {
        let x = a.condition, y = b.condition
        if a.coversHelpers != true, b.coversHelpers != true,
           case .app(let first) = x.app, case .app(let second) = y.app, !first.isSameApp(as: second),
           !first.coversVersion(of: second), !second.coversVersion(of: first) { return false }
        switch (x.server, y.server) {
        case (.host(let h), .host(let g)) where h != g: return false
        case (.host(let h), .domain(let d)) where !DomainName.matches(host: h, domain: d): return false
        case (.domain(let d), .host(let h)) where !DomainName.matches(host: h, domain: d): return false
        case (.domain(let d), .domain(let e)) where !DomainName.matches(host: d, domain: e) && !DomainName.matches(host: e, domain: d):
            return false
        case (.cidr(let c), .cidr(let d)) where !c.covers(d) && !d.covers(c): return false
        default: break
        }
        if !x.port.covers(y.port), !y.port.covers(x.port), case .single = x.port, case .single = y.port { return false }
        if x.direction != .both, y.direction != .both, x.direction != y.direction { return false }
        return true
    }

    private func blocklistWouldWin(_ rule: Rule, _ cover: Rule) -> Bool {
        guard rule.action == .allow, !cover.isPriority, rule.condition.direction != .incoming else { return false }
        let hit: BlocklistIndex.Hit?
        switch rule.condition.server {
        case .any, .unsupported: return false
        case .group, .network, .regex: return true
        case .host(let name), .domain(let name):
            hit = IPAddress(name) == nil ? blocked.match(host: name, ip: nil) : blocked.match(host: nil, ip: name)
        case .cidr(let range): hit = blocked.match(host: nil, ip: range.network.description)
        }
        guard let hit else { return false }
        return !(hit.specificity > rule.condition.specificity) && hit.specificity > cover.condition.specificity
    }
}
