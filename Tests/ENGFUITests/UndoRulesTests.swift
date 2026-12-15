import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Undo for rule changes") struct UndoRulesTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.bootstrapDefaults()
        m.isLoaded = true
        m.observeRuleChange()
        return m
    }

    private func add(_ m: AppModel, _ host: String) throws -> Rule {
        let group = try #require(m.defaultGroup)
        return try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host(host)), createdAt: Date().addingTimeInterval(-100), groupID: group.id)))
    }

    @Test func aDeletedRuleComesBackAndGoesAgain() throws {
        let m = try model()
        let r = try add(m, "ads.example")
        _ = m.deleteRule(r.id)
        #expect(m.rule(id: r.id) == nil && m.undoRuleTitle == "deleted 1 rule")
        m.undoRuleChange()
        #expect(m.rule(id: r.id) != nil && m.redoRuleTitle == "deleted 1 rule")
        m.redoRuleChange()
        #expect(m.rule(id: r.id) == nil)
    }

    @Test func undoingAnAddRecordsTheDeletionForSync() throws {
        let m = try model()
        let r = try add(m, "ads.example")
        m.undoRuleChange()
        #expect(m.rule(id: r.id) == nil)
        #expect(m.syncTombstones.contains { $0.id == r.id })
    }

    @Test func deletingAGroupRecordsItsRulesForSync() throws {
        let m = try model()
        let group = m.addGroup(name: "Work")
        let r = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("x.example")), groupID: group.id)))
        #expect(m.deleteGroup(group.id))
        #expect(m.syncTombstones.contains { $0.id == r.id })
    }

    @Test func anEditIsTakenBackWithoutLosingTheCounters() throws {
        let m = try model()
        var r = try add(m, "ads.example")
        r.action = .allow
        m.updateRule(r)
        m.rules[0].matchCount = 7
        m.undoRuleChange()
        let back = try #require(m.rule(id: r.id))
        #expect(back.action == .deny && back.matchCount == 7)
    }

    @Test func aDeletedGroupComesBackWithItsRulesAndIsOn() throws {
        let m = try model()
        let g = m.addGroup(name: "Work", color: m.nextGroupColor)
        let rule = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("w.example")), createdAt: Date().addingTimeInterval(-100), groupID: g.id)))
        _ = m.deleteGroup(g.id)
        #expect(m.group(id: g.id) == nil && m.rule(id: rule.id) == nil)
        m.undoRuleChange()
        #expect(m.group(id: g.id) != nil && m.rule(id: rule.id) != nil)
        #expect(m.profiles.allSatisfy { $0.enabledGroupIDs.contains(g.id) })
    }

    @Test func aNewChangeAfterUndoEndsRedo() throws {
        let m = try model()
        _ = try add(m, "a.example")
        m.undoRuleChange()
        _ = try add(m, "b.example")
        #expect(m.redoRuleTitle == nil)
    }

    @Test func aTemporaryRuleStaysWhenUndoRestoresTheRest() throws {
        let m = try model()
        let r = try add(m, "a.example")
        let group = try #require(m.defaultGroup)
        let temp = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("t.example")), createdAt: Date().addingTimeInterval(-100), lifetime: .untilQuit, groupID: group.id)))
        _ = try add(m, "b.example")
        m.undoRuleChange()
        #expect(m.rule(id: r.id) != nil && m.rule(id: temp.id) != nil && m.rules.count == 2)
    }

    @Test func anUndoneDeleteKeepsItsPlaceInTopToBottomOrder() throws {
        let m = try model()
        let a = try add(m, "a.example"), b = try add(m, "b.example"), c = try add(m, "c.example")
        m.setTopToBottom(true)
        m.moveInOrder([c.id], before: m.evaluationOrder?.first, separator: nil)
        m.observeRuleChange()
        let placed = try #require(m.evaluationOrder)
        _ = m.deleteRule(a.id)
        m.undoRuleChange()
        #expect(m.evaluationOrder == placed)
        #expect(m.rule(id: a.id) != nil && m.rule(id: b.id) != nil)
    }

    @Test func movingARuleIsAnUndoStep() throws {
        let m = try model()
        _ = try add(m, "a.example")
        _ = try add(m, "b.example")
        m.setTopToBottom(true)
        m.observeRuleChange()
        let before = try #require(m.evaluationOrder)
        let last = try #require(before.last)
        m.moveInOrder([last], before: before.first, separator: nil)
        #expect(m.undoRuleTitle == "moved rules")
        #expect(m.evaluationOrder != before)
        m.undoRuleChange()
        #expect(m.evaluationOrder == before)
        m.redoRuleChange()
        #expect(m.evaluationOrder?.first == last)
    }
}
