import Foundation
import Testing
@testable import ENGFCore

@Suite("Deny all rule") struct DenyAllRuleTests {
    private func engine(_ rules: [Rule], groups: [RuleGroup] = [Fx.group]) -> RuleEngine {
        RuleEngine(.init(rules: rules, groups: groups))
    }

    private func denyAll(_ change: (inout Rule) -> Void = { _ in }) -> Rule {
        var rule = Rule(action: .deny, condition: RuleCondition(), groupID: Fx.group.id)
        change(&rule)
        return rule
    }

    @Test func aDenyForEveryConnectionIsFound() {
        let rule = denyAll()
        #expect(engine([rule]).denyAllRule(at: Fx.t0)?.id == rule.id)
        let both = denyAll { $0.condition.direction = .both }
        #expect(engine([both]).denyAllRule(at: Fx.t0)?.id == both.id)
    }

    @Test func aNarrowerOrDifferentRuleIsNot() {
        let narrower: [Rule] = [
            denyAll { $0.condition.port = .single(443) },
            denyAll { $0.condition.server = .domain("example.com") },
            denyAll { $0.condition.app = .app(AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)) },
            denyAll { $0.condition.transport = .udp },
            denyAll { $0.condition.direction = .incoming },
            denyAll { $0.condition.geo = .countries(["RU"]) },
            denyAll { $0.vpn = .required },
            denyAll { $0.action = .ask },
            denyAll { $0.action = .allow },
            denyAll { $0.isEnabled = false },
        ]
        for rule in narrower { #expect(engine([rule]).denyAllRule(at: Fx.t0) == nil) }
    }

    @Test func aRuleInADisabledGroupOrAnExpiredOneIsNot() {
        var off = Fx.group
        off.isEnabled = false
        #expect(engine([denyAll()], groups: [off]).denyAllRule(at: Fx.t0) == nil)
        let expired = denyAll { $0.lifetime = .until(Fx.t0.addingTimeInterval(-60)) }
        #expect(engine([expired]).denyAllRule(at: Fx.t0) == nil)
    }

    @Test func anAskForEveryConnectionAboveItDecidesFirst() {
        let ask = denyAll { $0.action = .ask }
        let deny = denyAll()
        let rules = [deny, ask]
        let askFirst = RuleEngine(.init(rules: rules, groups: [Fx.group], order: [ask.id, deny.id]))
        #expect(askFirst.denyAllRule(at: Fx.t0) == nil)
        let denyFirst = RuleEngine(.init(rules: rules, groups: [Fx.group], order: [deny.id, ask.id]))
        #expect(denyFirst.denyAllRule(at: Fx.t0)?.id == deny.id)
    }

    @Test func byPrecedenceDenyBeatsAskUnlessTheAskHasPriority() {
        let deny = denyAll()
        #expect(engine([denyAll { $0.action = .ask }, deny]).denyAllRule(at: Fx.t0)?.id == deny.id)
        let priorityAsk = denyAll { $0.action = .ask; $0.isPriority = true }
        #expect(engine([deny, priorityAsk]).denyAllRule(at: Fx.t0) == nil)
        let denyBoth = denyAll { $0.condition.direction = .both }
        #expect(engine([denyBoth, denyAll { $0.action = .ask }]).denyAllRule(at: Fx.t0) == nil)
    }
}
