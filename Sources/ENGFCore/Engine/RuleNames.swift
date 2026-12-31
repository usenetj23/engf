import ENGFRust
import Foundation

public struct RuleNames: Sendable, Equatable {
    public private(set) var denied: Set<String> = []
    public private(set) var spared: Set<String> = []

    public init(_ rules: [Rule], now: Date) {
        let naming = rules.lazy.compactMap { rule -> (rule: Rule, name: String, isDomain: Bool)? in
            guard rule.isEnabled, !rule.lifetime.isExpired(at: now) else { return nil }
            return switch rule.condition.server {
            case .domain(let name): (rule, name, true)
            case .host(let name): (rule, name, false)
            default: nil
            }
        }
        var wire = RuleWire()
        wire.list(Array(naming)) { wire, item in
            let (rule, condition) = (item.rule, item.rule.condition)
            wire.text(DomainName.normalize(item.name))
            wire.flag(rule.action == .allow)
            wire.flag(rule.scheduledAction == .allow)
            wire.flag(rule.action == .deny)
            wire.flag(item.isDomain && condition == RuleCondition(server: condition.server, direction: condition.direction))
            wire.flag(rule.scheduleID != nil || rule.sectionScheduleID != nil)
        }
        var reader = WireReader(WireReader.filled { out, room in wire.read { engf_rule_names($0, $1, out, room) } })
        guard let denied = reader.list({ $0.text() }), let spared = reader.list({ $0.text() }) else { return }
        (self.denied, self.spared) = (Set(denied), Set(spared))
    }
}
