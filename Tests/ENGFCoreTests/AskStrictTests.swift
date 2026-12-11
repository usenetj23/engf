import Foundation
import Testing
@testable import ENGFCore

struct AskStrictTests {
    private func rule(_ action: RuleAction, strict: Bool?) -> Rule {
        var rule = Rule(action: action, condition: RuleCondition(), groupID: UUID())
        rule.blocksUnlessAllowed = strict
        return rule
    }

    private func requiresAllow(_ rule: Rule) -> Bool {
        var configuration = RuleEngine.Configuration()
        configuration.rules = [rule]
        return RuleEngine(configuration).requiresAllow(Verdict(action: .ask, source: .rule(rule.id), reason: ""))
    }

    @Test func onlyARuleThatSaysSoRequiresAnAllow() {
        #expect(requiresAllow(rule(.ask, strict: true)))
        #expect(!requiresAllow(rule(.ask, strict: nil)))
        #expect(!RuleEngine(RuleEngine.Configuration()).requiresAllow(Verdict(action: .ask, source: .modeDefault(.alert), reason: "")))
    }

    @Test func theChoiceIsSavedAndOlderRulesStillDecode() throws {
        let strict = rule(.ask, strict: true)
        #expect(try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(strict)).blocksUnlessAllowed == true)
        #expect(try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule(.ask, strict: nil))).blocksUnlessAllowed == nil)
    }
}
