import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rules that apply to an application") struct RulesAffectingTests {
    @Test func listsOwnAndGeneralRulesStrongestFirst() async throws {
        let model = AppModel(store: try Store(location: .memory))
        await model.load()
        let group = try #require(model.groups.first).id
        let general = Rule(action: .deny, condition: RuleCondition(app: .any, server: .domain("chat.example")), groupID: group)
        let own = Rule(action: .allow, condition: RuleCondition(app: .app(T.slack.ref()), server: .domain("chat.example")), groupID: group)
        let other = Rule(action: .allow, condition: RuleCondition(app: .app(T.browser.ref())), groupID: group)
        for rule in [general, own, other] { model.addRule(rule) }

        let shown = model.rulesAffecting(T.slack).map(\.id).filter { [general.id, own.id, other.id].contains($0) }

        #expect(shown == [own.id, general.id])
    }

    @Test func followsTheListOrderAndLaterChanges() async throws {
        let model = AppModel(store: try Store(location: .memory))
        await model.load()
        let group = try #require(model.groups.first).id
        var programs = AppGroup(name: "Chat")
        model.put(appGroups: [programs])
        let general = Rule(action: .deny, condition: RuleCondition(app: .any), groupID: group)
        let grouped = Rule(action: .allow, condition: RuleCondition(app: .group(programs.id), server: .domain("chat.example")), groupID: group)
        for rule in [general, grouped] { model.addRule(rule) }
        func shown() -> [UUID] { model.rulesAffecting(T.slack).map(\.id).filter { [general.id, grouped.id].contains($0) } }
        #expect(shown() == [general.id] && !model.rules(for: T.slack).contains { $0.id == grouped.id })

        programs.members = [T.slack.ref()]
        model.put(appGroups: [programs])
        #expect(shown() == [grouped.id, general.id] && model.rules(for: T.slack).contains { $0.id == grouped.id })

        model.evaluationOrder = [general.id, grouped.id]
        #expect(shown() == [general.id, grouped.id])
    }
}
