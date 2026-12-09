import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Group of a rule made for an application") struct RuleGroupChoiceTests {
    private func model() throws -> (AppModel, RuleGroup, RuleGroup) {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        let main = try #require(m.defaultGroup)
        let other = m.addGroup(name: "Browsers")
        return (m, main, other)
    }

    private func rule(_ app: AppIdentity, in group: RuleGroup) -> Rule {
        Rule(action: .allow, condition: RuleCondition(app: .app(app.ref()), server: .host("a.example.com")), groupID: group.id)
    }

    private let connection = Connection(app: T.browser, endpoint: Endpoint(host: "b.example.com", ip: "203.0.113.9", port: 443, transport: .tcp),
                                        direction: .outgoing, verdict: Verdict(action: .deny, source: .oneTimeDecision, reason: "test"))

    @Test func joinsTheGroupThatAlreadyHoldsTheApplication() throws {
        let (m, _, other) = try model()
        m.addRule(rule(T.browser, in: other))
        #expect(m.ruleGroup(forNewRuleOf: T.browser)?.id == other.id)
        #expect(m.setDecision(.allow, for: connection)?.groupID == other.id)
    }

    @Test func anUnknownApplicationGoesToTheDefaultGroup() throws {
        let (m, main, other) = try model()
        m.addRule(rule(T.slack, in: other))
        #expect(m.ruleGroup(forNewRuleOf: T.browser)?.id == main.id)
    }

    @Test func aGroupThatIsOffIsNotChosen() throws {
        let (m, main, other) = try model()
        m.addRule(rule(T.browser, in: other))
        m.setGroupEnabled(other.id, false)
        #expect(m.ruleGroup(forNewRuleOf: T.browser)?.id == main.id)
    }
}
