import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Contain an agent in the app") struct ContainAgentModelTests {
    private let agent = AppIdentity(name: "claude", path: "/Users/me/.local/share/claude/versions/2.1.341", signing: .adHoc).ref()

    func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        return m
    }

    @Test func makesOneGroupNamedAfterTheAgentThatCanBeSwitchedOff() async throws {
        let m = try model()
        await m.start()
        let group = try #require(m.containAgent(agent, providerDomains: ["anthropic.com"], domains: [], localNetwork: false))
        #expect(group.name == "Contained: claude")
        #expect(!m.rules.filter { $0.groupID == group.id }.isEmpty)
        m.setGroupEnabled(group.id, false)
        #expect(m.containmentGroup(for: agent)?.isEnabled == false)
        #expect(m.containAgent(agent, providerDomains: [], domains: [], localNetwork: false) == nil)
        await m.stop()
    }

    @Test func oneStepBackTakesAllItsRules() async throws {
        let m = try model()
        await m.start()
        let before = m.rules.map(\.id)
        #expect(m.containAgent(agent, providerDomains: ["anthropic.com"], domains: ["example.net"], localNetwork: true) != nil)
        #expect(m.rules.count > before.count + 1)
        m.undoRuleChange()
        #expect(m.rules.map(\.id) == before)
        await m.stop()
    }

    @Test func isRefusedWhileSettingsAreLocked() async throws {
        let m = try model()
        await m.start()
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        let count = m.rules.count
        #expect(m.containAgent(agent, providerDomains: [], domains: [], localNetwork: false) == nil)
        #expect(m.rules.count == count && m.lastError != nil)
        await m.stop()
    }

    @Test func leavesOutAServerTheRulesAlreadyDeny() async throws {
        let m = try model()
        await m.start()
        m.blockHost("example.org")
        let plan = m.containmentPlan(agent: agent, providerDomains: [], domains: ["example.org", "example.net"], localNetwork: false)
        #expect(plan.keptBlocked.count == 1 && plan.keptBlocked[0].hasPrefix("example.org"))
        await m.stop()
    }
}
