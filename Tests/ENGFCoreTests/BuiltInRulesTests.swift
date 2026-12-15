import Foundation
import Testing
@testable import ENGFCore

@Suite("Built-in rules") struct BuiltInRulesTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func theFactoryRulesAreTheThreeBuiltInGroupsRules() {
        let rules = BuiltInRules.factory(createdAt: now)
        let groups = Set(rules.map(\.groupID))
        #expect(groups == [AppleServices.groupID, AppleServices.iCloudGroupID, LocalDiscovery.groupID])
        #expect(rules.count == AppleServices.rules(createdAt: now).count + AppleServices.iCloudRules(createdAt: now).count
                + LocalDiscovery.rules(createdAt: now).count)
        #expect(Set(rules.map(\.id)).count == rules.count)
    }

    @Test func rulesAndGroupsAreRecognisedById() {
        let rule = BuiltInRules.factory(createdAt: now)[0]
        #expect(BuiltInRules.isBuiltIn(ruleID: rule.id))
        #expect(!BuiltInRules.isBuiltIn(ruleID: UUID()))
        #expect(BuiltInRules.isBuiltIn(groupID: LocalDiscovery.groupID))
        #expect(!BuiltInRules.isBuiltIn(groupID: UUID()))
    }

    @Test func switchingOffAndUsageDoNotCountAsAChange() throws {
        var rule = BuiltInRules.factory(createdAt: now)[0]
        #expect(!BuiltInRules.isChanged(rule))
        rule.isEnabled = false
        rule.matchCount = 9
        rule.lastMatchedAt = now
        rule.modifiedAt = now
        rule.notes = "mine"
        #expect(!BuiltInRules.isChanged(rule))
    }

    @Test func aChangedActionOrConditionCounts() {
        var action = BuiltInRules.factory(createdAt: now)[0]
        action.action = .deny
        #expect(BuiltInRules.isChanged(action))
        var condition = BuiltInRules.factory(createdAt: now)[0]
        condition.condition.port = .single(1)
        #expect(BuiltInRules.isChanged(condition))
        var moved = BuiltInRules.factory(createdAt: now)[0]
        moved.groupID = UUID()
        #expect(BuiltInRules.isChanged(moved))
        var priority = BuiltInRules.factory(createdAt: now)[0]
        priority.isPriority = true
        #expect(BuiltInRules.isChanged(priority))
    }

    @Test func aRuleOfTheUserIsNeverChanged() {
        #expect(!BuiltInRules.isChanged(Rule(action: .deny, condition: RuleCondition(), groupID: UUID())))
    }

    @Test func restoringKeepsTheUsersSwitchAndUsage() throws {
        var rule = BuiltInRules.factory(createdAt: now)[0]
        let factory = rule
        rule.action = .deny
        rule.isEnabled = false
        rule.matchCount = 4
        let restored = try #require(BuiltInRules.restored(rule))
        #expect(restored.action == factory.action)
        #expect(restored.isEnabled == false)
        #expect(restored.matchCount == 4)
        #expect(!BuiltInRules.isChanged(restored))
    }
}
