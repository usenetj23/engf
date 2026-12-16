import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Deny all warning") @MainActor struct DenyAllWarningTests {
    @Test func alertModeWithADenyAllRuleIsReported() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let group = model.addGroup(name: "Mine")
        model.setMode(.alert)
        #expect(model.denyAllRuleID == nil)
        let rule = try #require(model.addRule(Rule(action: .deny, condition: RuleCondition(), groupID: group.id)))
        #expect(model.denyAllRuleID == rule.id)
        model.setMode(.silentDeny)
        #expect(model.denyAllRuleID == nil)
        model.setMode(.alert)
        #expect(model.denyAllRuleID == rule.id)
        model.setFilterEnabled(false)
        #expect(model.denyAllRuleID == nil)
    }

    @Test func anAskRuleForEverythingIsNotReported() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let group = model.addGroup(name: "Mine")
        model.setMode(.alert)
        _ = model.addRule(Rule(action: .ask, condition: RuleCondition(), groupID: group.id))
        #expect(model.denyAllRuleID == nil)
    }
}
