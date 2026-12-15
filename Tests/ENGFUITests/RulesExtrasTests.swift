import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct RulesExtrasTests {
    private func model() throws -> AppModel { AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator()) }

    @Test func exportingASelectionKeepsOnlyThoseRulesAndTheirGroups() throws {
        let m = try model()
        let one = m.addGroup(name: "One"), two = m.addGroup(name: "Two")
        let kept = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .host("a.example")), groupID: one.id)))
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .host("b.example")), groupID: two.id))
        let archive = try RulesArchive.decode(try m.exportRulesJSON(only: [kept.id]))
        #expect(archive.rules.map(\.id) == [kept.id])
        #expect(archive.groups.map(\.id) == [one.id])
    }

    @Test func severalRulesCopiedAsJSONPasteBackAsOneArchiveWithoutTheirCounts() throws {
        let m = try model()
        let group = m.addGroup(name: "G")
        var counted = Rule(action: .allow, condition: RuleCondition(app: .any, server: .host("a.example")), groupID: group.id)
        counted.matchCount = 7
        let a = try #require(m.addRule(counted))
        let b = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .host("b.example")), groupID: group.id)))
        let text = try #require(String(data: try m.exportRulesJSON(withStatistics: false, only: [a.id, b.id]), encoding: .utf8))
        let pasted = try RulePaste.parse(text) { _ in throw RulePaste.Failure("not the short form") }
        guard case .archive(let archive) = pasted else { Issue.record("not an archive"); return }
        #expect(Set(archive.rules.map(\.id)) == [a.id, b.id])
        #expect(archive.rules.allSatisfy { $0.matchCount == 0 })
    }

    @Test func theBroadListHoldsRulesForAnyServerAndPort() throws {
        let m = try model()
        let group = m.addGroup(name: "G")
        let broad = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any), groupID: group.id)))
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, port: .single(443)), groupID: group.id))
        let listed = m.ruleRows(suggestions: [:]).filter { RuleSmartList.broad.matches($0) }
        #expect(listed.map(\.id) == [broad.id])
    }

    @Test func aNoteBelongsToTheApplicationAndAnEmptyOneIsDropped() throws {
        let m = try model()
        let ref = AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path)
        m.setNote("Used by the backup", for: ref)
        #expect(m.note(for: ref) == "Used by the backup")
        let read = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(m.settings))
        #expect(read.appNotes == m.settings.appNotes)
        m.setNote("", for: ref)
        #expect(m.settings.appNotes.isEmpty)
    }
}
