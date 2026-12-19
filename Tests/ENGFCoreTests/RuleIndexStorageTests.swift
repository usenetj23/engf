import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule index storage") struct RuleIndexStorageTests {
    private func base(_ rules: [Rule]) -> UnsafeRawPointer? { rules.withUnsafeBufferPointer { $0.baseAddress.map(UnsafeRawPointer.init) } }

    @Test func keepsTheSameArrayWhenEveryRuleCounts() {
        var r = RuleCoreFixture.Seeded(state: 5)
        let rules = RuleCoreFixture.configuration(&r, rules: 200).rules.map { rule -> Rule in
            var copy = rule
            copy.isEnabled = true
            return copy
        }
        let index = RuleIndex(rules: rules, activeGroupIDs: Set(rules.map(\.groupID)))
        #expect(index.allRules == rules)
        #expect(base(index.allRules) == base(rules))
    }

    @Test func leavesOutDisabledRulesAndInactiveGroups() {
        var r = RuleCoreFixture.Seeded(state: 6)
        let rules = RuleCoreFixture.configuration(&r, rules: 200).rules
        let active = Set(rules.map(\.groupID).prefix(1))
        let index = RuleIndex(rules: rules, activeGroupIDs: active)
        #expect(index.allRules == rules.filter { $0.isEnabled && active.contains($0.groupID) })
    }
}
