import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule history: undo and redo") struct RuleHistoryTests {
    let group = RuleGroup(name: "Mine")

    func rule(_ host: String, id: UUID = UUID(), lifetime: RuleLifetime = .forever) -> Rule {
        Rule(id: id, action: .deny, condition: RuleCondition(server: .host(host)), createdAt: Date(timeIntervalSince1970: 1_000),
             lifetime: lifetime, groupID: group.id)
    }

    func snapshot(_ rules: [Rule], groups: [RuleGroup]? = nil) -> RuleSetSnapshot {
        RuleSetSnapshot(rules: rules, groups: groups ?? [group], appGroups: [], hostGroups: [], portGroups: [])
    }

    @Test func theFirstObservationIsOnlyAStartingPoint() {
        var history = RuleHistory()
        history.observe(snapshot([rule("a.example")]))
        #expect(history.undoSummary == nil)
    }

    @Test func undoGoesBackAndRedoForward() throws {
        var history = RuleHistory()
        let a = rule("a.example"), b = rule("b.example")
        history.observe(snapshot([a]))
        history.observe(snapshot([a, b]))
        #expect(history.undoSummary == "added 1 rule")
        let undone = history.undo()
        let back = try #require(undone)
        #expect(back.rules.rules.map(\.id) == [a.id] && history.redoSummary == "added 1 rule")
        let redone = history.redo()
        let forward = try #require(redone)
        #expect(forward.rules.rules.map(\.id) == [a.id, b.id] && history.undoSummary == "added 1 rule")
    }

    @Test func aNewChangeEndsTheRedoPath() {
        var history = RuleHistory()
        let a = rule("a.example")
        history.observe(snapshot([a]))
        history.observe(snapshot([a, rule("b.example")]))
        _ = history.undo()
        history.observe(snapshot([a, rule("c.example")]))
        #expect(history.redoSummary == nil)
    }

    @Test func aCounterGoingUpIsNotAChange() {
        var history = RuleHistory()
        var a = rule("a.example")
        history.observe(snapshot([a]))
        a.matchCount = 40
        a.lastMatchedAt = Date()
        history.observe(snapshot([a]))
        #expect(history.undoSummary == nil)
    }

    @Test func temporaryRulesAreNotPartOfIt() {
        var history = RuleHistory()
        let a = rule("a.example")
        history.observe(snapshot([a]))
        history.observe(snapshot([a, rule("t.example", lifetime: .untilQuit)]))
        #expect(history.undoSummary == nil)
    }

    @Test func theSummarySaysWhatChanged() {
        let a = rule("a.example"), b = rule("b.example")
        var edited = a
        edited.action = .allow
        let old = snapshot([a, b])
        #expect(snapshot([edited]).summary(since: old) == "deleted 1 rule, changed 1 rule")
        #expect(snapshot([a, b], groups: [group, RuleGroup(name: "New")]).summary(since: old) == "changed groups")
    }

    @Test func onlyTheLastTenAreKept() {
        var history = RuleHistory()
        history.observe(snapshot([]))
        var rules: [Rule] = []
        for n in 0..<15 { rules.append(rule("h\(n).example")); history.observe(snapshot(rules)) }
        var steps = 0
        while history.undo() != nil { steps += 1 }
        #expect(steps == RuleHistory.limit)
    }

    @Test func aTemporaryRuleMadeLastingIsAChangeOfIt() throws {
        var history = RuleHistory()
        var timed = rule("a.example", lifetime: .until(Date(timeIntervalSince1970: 2_000)))
        let before = timed
        history.observe(snapshot([]))
        history.absorb(snapshot([timed])) { $0.condition == $1.condition }
        timed.lifetime = .forever
        history.observe(snapshot([timed]))
        #expect(history.undoSummary == "changed 1 rule")
        let undone = history.undo()
        #expect(try #require(undone).rules.temporary == [before])
    }
}
