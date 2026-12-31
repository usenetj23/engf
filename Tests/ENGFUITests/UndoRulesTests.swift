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

    @Test func aGroupThatComesBackIsOnOnlyWhereItWas() async throws {
        let store = try Store(location: .memory), m = AppModel(store: store)
        m.bootstrapDefaults()
        m.isLoaded = true
        m.observeRuleChange()
        let home = try #require(m.profiles.first), g = m.addGroup(name: "Work"), away = m.addProfile(name: "Away"), cafe = m.addProfile(name: "Cafe")
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("w.example")), groupID: g.id))
        for profile in [away, cafe] { m.setGroup(g.id, enabled: false, in: profile.id) }
        func on() -> Set<UUID> { Set(m.profiles.filter { $0.enabledGroupIDs.contains(g.id) }.map(\.id)) }
        func saved() async throws -> Set<UUID> {
            await m.flushPersistence()
            return Set(try await store.loadConfiguration().profiles.filter { $0.enabledGroupIDs.contains(g.id) }.map(\.id))
        }
        let was = on()
        #expect(was.contains(home.id) && was.isDisjoint(with: [away.id, cafe.id]))
        #expect(m.deleteGroup(g.id) && on().isEmpty)
        let blocking = m.addGroup(name: "Blocks")
        for _ in 0..<2 {
            m.undoRuleChange()
            #expect(m.group(id: blocking.id) == nil && m.profiles.allSatisfy { !$0.enabledGroupIDs.contains(blocking.id) })
            m.undoRuleChange()
            let back = try await saved()
            #expect(on() == was && back == was)
            m.redoRuleChange()
            let gone = try await saved()
            #expect(on().isEmpty && gone.isEmpty)
            m.redoRuleChange()
            #expect(m.group(id: blocking.id) != nil && m.activeProfile?.enabledGroupIDs.contains(blocking.id) == true)
        }
    }

    @Test func aSwitchBetweenTheStepsIsKept() throws {
        let m = try AppModel(store: Store(location: .memory))
        m.bootstrapDefaults()
        m.isLoaded = true
        m.observeRuleChange()
        let away = m.addProfile(name: "Away"), g = m.addGroup(name: "Work")
        func isOn() -> Bool? { m.profiles.first { $0.id == away.id }?.enabledGroupIDs.contains(g.id) }
        for isEnabled in [false, true, false] {
            m.setGroup(g.id, enabled: isEnabled, in: away.id)
            m.undoRuleChange()
            #expect(m.group(id: g.id) == nil)
            m.redoRuleChange()
            #expect(isOn() == isEnabled)
        }
        #expect(m.deleteGroup(g.id))
        for isEnabled in [true, false] {
            m.undoRuleChange()
            m.setGroup(g.id, enabled: isEnabled, in: away.id)
            m.redoRuleChange()
            #expect(m.group(id: g.id) == nil)
            m.undoRuleChange()
            #expect(isOn() == isEnabled)
            m.redoRuleChange()
        }
    }

    @Test(arguments: [RuleAction.allow, .deny]) func inAProfileMadeSinceOnlyAGroupThatBlocksIsOn(_ action: RuleAction) throws {
        let m = try model()
        let g = m.addGroup(name: "Work")
        _ = m.addRule(Rule(action: action, condition: RuleCondition(server: .host("w.example")), groupID: g.id))
        #expect(m.deleteGroup(g.id))
        let new = m.addProfile(name: "New")
        m.undoRuleChange()
        #expect(m.group(id: g.id) != nil)
        #expect(m.profiles.first { $0.id == new.id }?.enabledGroupIDs.contains(g.id) == (action == .deny))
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

    @Test func aBlockThatEndsAgainStandsAboveWhatAllowsIt() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.addAutomaticSeparator(.temporary)
        let home = try #require(m.groups.first).id
        var block = Rule(action: .deny, condition: RuleCondition(server: .host("a.example.com")), lifetime: .untilRestart, groupID: home)
        m.addRule(block)
        m.observeRuleChange()
        block.lifetime = .forever
        #expect(m.updateRule(block) && m.undoRuleTitle == "changed 1 rule")
        m.setTopToBottom(true)
        let allow = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .domain("example.com")), lifetime: .untilRestart, groupID: home)))
        m.undoRuleChange()
        #expect(m.rule(id: block.id)?.lifetime == .untilRestart)
        let order = try #require(m.evaluationOrder)
        #expect(try #require(order.firstIndex(of: block.id)) < #require(order.firstIndex(of: allow.id)))
    }
}
