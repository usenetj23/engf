import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Impact preview in the model") struct ImpactPreviewModelTests {
    private static func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.handle(.opened(T.flow(T.slack, host: "wss-primary.slack.com", ip: "203.0.113.24")))
        m.refreshConnections()
        return m
    }

    @Test func aRuleNotSavedYetIsPreviewedWithoutBeingAdded() async throws {
        let m = try Self.model()
        m.setMode(.silentAllow)
        let group = try #require(m.defaultGroup)
        let rule = Rule(action: .deny, condition: RuleCondition(server: .domain("slack.com")), groupID: group.id)
        let rulesBefore = m.rules
        let preview = await m.previewImpact(of: rule)
        #expect(preview.denied.map(\.appName) == ["Slack"])
        #expect(m.rules == rulesBefore)
    }

    @Test func aProfileSwitchIsPreviewedWithoutSwitching() async throws {
        let m = try Self.model()
        m.setMode(.silentAllow)
        let strict = Profile(name: "Strict", mode: .silentDeny)
        let active = m.activeProfileID
        let preview = await m.previewImpact(ofSwitchingTo: strict)
        #expect(preview.total(.denied) == 1)
        #expect(m.activeProfileID == active && m.mode == .silentAllow)
    }
}
