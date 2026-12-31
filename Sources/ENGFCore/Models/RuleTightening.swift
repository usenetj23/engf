import ENGFRust
import Foundation

public enum RuleTightening {
    private enum Edit: UInt8 { case rule, ruleByProgram, newRule, group, object, profile }

    public static func onlyTightens(_ current: Rule, to edited: Rule) -> Bool { current.isManaged == edited.isManaged && holdsMore(.rule, current, edited) }

    public static func onlyBlocks(_ rule: Rule) -> Bool { !rule.isManaged && holdsMore(.newRule, nil, rule) }

    public static func mayLoosen(_ current: Rule, to edited: Rule) -> Bool {
        current.isManaged || edited.isManaged || !holdsMore(.ruleByProgram, current, edited)
    }

    public static func onlyTightens(_ current: RuleGroup, to edited: RuleGroup) -> Bool { holdsMore(.group, current, edited) }

    public static func onlyRenames(_ current: AppGroup, to edited: AppGroup) -> Bool { holdsMore(.object, current, edited) }
    public static func onlyRenames(_ current: HostGroup, to edited: HostGroup) -> Bool { holdsMore(.object, current, edited) }
    public static func onlyRenames(_ current: PortGroup, to edited: PortGroup) -> Bool { holdsMore(.object, current, edited) }

    public static func onlyTightens(_ current: Profile, to edited: Profile) -> Bool { holdsMore(.profile, current, edited) }

    public static func withoutDoubles(_ rules: [Rule], now: Date = Date()) -> [Rule] {
        var places: [UUID: Int] = [:], kept: [Rule] = []
        for rule in rules {
            guard let place = places[rule.id] else {
                places[rule.id] = kept.count
                kept.append(rule)
                continue
            }
            if holdsMoreBack(rule, than: kept[place], now: now) { kept[place] = rule }
        }
        return kept
    }

    private static func holdsMoreBack(_ rule: Rule, than other: Rule, now: Date) -> Bool {
        func strength(_ rule: Rule) -> Int {
            guard rule.isEnabled, !rule.lifetime.isExpired(at: now) else { return 1 }
            return switch rule.action {
            case .deny: 3
            case .ask: 2
            case .pass: 1
            case .allow: 0
            }
        }
        let (new, old) = (strength(rule), strength(other))
        guard new == old else { return new > old }
        guard new == 3, rule.lifetime != other.lifetime else { return false }
        switch (rule.lifetime, other.lifetime) {
        case (.forever, _): return true
        case (.until(let end), .until(let otherEnd)): return end >= otherEnd
        default: return false
        }
    }

    private static func holdsMore<Item: Encodable>(_ edit: Edit, _ current: Item?, _ edited: Item) -> Bool {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let after = try? encoder.encode(edited), let before = try? current.map(encoder.encode) ?? Data() else { return false }
        return before.withUnsafeBytes { before in
            after.withUnsafeBytes { after in
                engf_holds_more(edit.rawValue, before.bindMemory(to: UInt8.self).baseAddress, before.count,
                                after.bindMemory(to: UInt8.self).baseAddress, after.count)
            }
        }
    }
}
