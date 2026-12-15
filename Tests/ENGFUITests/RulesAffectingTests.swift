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
}
