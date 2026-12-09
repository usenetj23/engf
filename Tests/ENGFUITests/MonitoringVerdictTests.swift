import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("What monitoring mode would have done") struct MonitoringVerdictTests {
    @Test func keepsTheActionItDidNotTake() {
        let rule = Rule(action: .deny, condition: RuleCondition(app: .any, geo: .countries(["RU"])), groupID: UUID())
        let group = RuleGroup(id: rule.groupID, name: "g", color: .blue, sortOrder: 0)
        let engine = RuleEngine(RuleEngine.Configuration(rules: [rule], groups: [group], monitorOnly: true), countryLookup: { _ in "RU" })
        let verdict = engine.evaluate(ConnectionRequest(app: T.browser, host: nil, ip: "203.0.113.9", port: 443))
        #expect(verdict.action == .allow)
        #expect(verdict.wouldHave == .deny)
        #expect(verdict.reason.contains("would have denied it"))
    }

    @Test func theRuleSentenceNamesTheCountries() {
        let rule = Rule(action: .deny, condition: RuleCondition(app: .any, direction: .both, geo: .countries(["CN", "RU"])), groupID: UUID())
        let sentence = RuleSentence.make(rule, appGroups: [])
        #expect(sentence.contains("Russia"))
        #expect(sentence.contains(" or "))
    }
}
