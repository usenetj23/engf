import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Protected built-in rules") struct BuiltInRulesModelTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.acceptAppleServicesOffer()
        m.insertLocalDiscovery()
        return m
    }

    private func builtIn(_ m: AppModel) throws -> Rule {
        try #require(m.rules.first { BuiltInRules.isBuiltIn(ruleID: $0.id) })
    }

    @Test func aBuiltInRuleCannotBeEdited() throws {
        let m = try model()
        var rule = try builtIn(m)
        rule.action = .deny
        m.updateRule(rule)
        #expect(m.rule(id: rule.id)?.action == .allow)
        #expect(m.lastError != nil)
    }

    @Test func aBuiltInRuleCanBeSwitchedOffAndOn() throws {
        let m = try model()
        let rule = try builtIn(m)
        m.setRuleEnabled(rule.id, false)
        #expect(m.rule(id: rule.id)?.isEnabled == false)
        var again = try #require(m.rule(id: rule.id))
        again.isEnabled = true
        m.updateRule(again)
        #expect(m.rule(id: rule.id)?.isEnabled == true)
        #expect(m.lastError == nil)
    }

    @Test func aBuiltInRuleCannotBeDeletedOrMoved() throws {
        let m = try model()
        let rule = try builtIn(m)
        let count = m.rules.count
        #expect(!m.deleteRule(rule.id))
        m.deleteRules([rule.id])
        let other = m.addGroup(name: "Mine")
        m.moveRule(rule.id, toGroup: other.id)
        #expect(m.rules.count == count)
        #expect(m.rule(id: rule.id)?.groupID == rule.groupID)
    }

    @Test func theRuleEditorDoesNotOpenForOne() throws {
        let m = try model()
        m.presentRuleEditor(editing: try builtIn(m))
        #expect(m.ruleEditorRequest == nil)
        #expect(m.lastError != nil)
    }

    @Test func aUsersRuleInABuiltInGroupStaysEditable() throws {
        let m = try model()
        var mine = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .domain("example.com")),
                                               groupID: LocalDiscovery.groupID)))
        mine.action = .deny
        m.updateRule(mine)
        #expect(m.rule(id: mine.id)?.action == .deny)
        #expect(m.deleteRule(mine.id))
    }

    @Test func restoringPutsBackAChangedAndAMissingRule() throws {
        let m = try model()
        let rules = m.rules.filter { BuiltInRules.isBuiltIn(ruleID: $0.id) }
        let changed = try #require(rules.first)
        let missing = try #require(rules.last)
        m.rules = m.rules.compactMap { rule in
            if rule.id == missing.id { return nil }
            guard rule.id == changed.id else { return rule }
            var copy = rule
            copy.action = .deny
            return copy
        }
        m.setRuleEnabled(changed.id, false)
        #expect(m.changedBuiltInRuleCount == 2)
        #expect(m.restoreBuiltInRules() == 2)
        #expect(m.rule(id: changed.id)?.action == changed.action)
        #expect(m.rule(id: changed.id)?.isEnabled == false)
        #expect(m.rule(id: missing.id) != nil)
        #expect(m.changedBuiltInRuleCount == 0)
    }

    @Test func restoringDoesNotCreateAGroupTheUserNeverHad() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.rules.removeAll { BuiltInRules.isBuiltIn(ruleID: $0.id) }
        m.groups.removeAll { BuiltInRules.isBuiltIn(groupID: $0.id) }
        #expect(m.restoreBuiltInRules() == 0)
        #expect(!m.rules.contains { BuiltInRules.isBuiltIn(ruleID: $0.id) })
    }

    @Test func tidyUpOffersNothingForABuiltInRule() throws {
        let m = try model()
        let old = Date(timeIntervalSinceNow: -400 * 86_400)
        m.rules = m.rules.map { rule in
            var copy = rule
            if BuiltInRules.isBuiltIn(ruleID: rule.id) { copy.createdAt = old }
            return copy
        }
        #expect(!m.ruleSuggestions.contains { BuiltInRules.isBuiltIn(ruleID: $0.ruleID) })
    }
}
