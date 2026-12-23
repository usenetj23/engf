import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("AI agent profile setup") struct AgentProfileModelTests {
    private let agent = AppIdentity(name: "claude", path: "/Users/me/.local/share/claude/versions/2.1.341", signing: .adHoc).ref()

    func model(_ store: Store) -> AppModel {
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        return m
    }

    @Test func makesAProfileWithItsOwnGroupThatNothingElseUses() async throws {
        let m = model(try Store(location: .memory))
        await m.start()
        let before = m.activeProfileID
        let servers = AgentProfile.servers(services: [AgentServiceCatalog.service("anthropic-api")!])
        let profile = try #require(m.createAgentProfile(name: "Claude", agents: [agent], servers: servers, activate: false))
        let group = try #require(m.groups.first { $0.name == "AI Agent: Claude" })
        #expect(profile.enabledGroupIDs.contains(group.id))
        #expect(m.profiles.filter { $0.enabledGroupIDs.contains(group.id) }.map(\.id) == [profile.id])
        #expect(m.activeProfileID == before)
        let mine = m.rules.filter { $0.groupID == group.id }
        let expected: Int = 2 * 3 + 2
        #expect(mine.count == expected)
        let noPriority = mine.allSatisfy { !$0.isPriority }
        #expect(noPriority)
        await m.stop()
    }

    @Test func thePackageManagersTemplateNamesItsGroupAndSymbol() async throws {
        let m = model(try Store(location: .memory))
        await m.start()
        let servers = AgentProfile.servers(services: [AgentServiceCatalog.service("npm")!])
        let profile = try #require(m.createAgentProfile(name: "Installs", agents: [agent], servers: servers, activate: false,
                                                        template: .packageManagers))
        let group = try #require(m.groups.first { $0.name == "Package Managers: Installs" })
        #expect(profile.enabledGroupIDs.contains(group.id) && profile.symbolName == "shippingbox")
        await m.stop()
    }

    @Test func activatingNowSwitchesToIt() async throws {
        let m = model(try Store(location: .memory))
        await m.start()
        let profile = try #require(m.createAgentProfile(name: "Claude", agents: [agent], servers: [], activate: true))
        #expect(m.activeProfileID == profile.id)
        await m.stop()
    }

    @Test func refusesAProfileWithoutAProgram() async throws {
        let m = model(try Store(location: .memory))
        await m.start()
        let count = m.profiles.count
        #expect(m.createAgentProfile(name: "Claude", agents: [], servers: [], activate: false) == nil)
        #expect(m.profiles.count == count && m.lastError != nil)
        await m.stop()
    }

    @Test func readsTheDomainsAProgramReachedFromTheLog() async throws {
        let store = try Store(location: .memory)
        let now = Date()
        func entry(_ host: String, _ at: Date) -> LogEntry {
            LogEntry(at: at, appID: "claude", appName: "claude", action: .allow, host: host, ip: "203.0.113.1", port: 443, transport: .tcp,
                     direction: .outgoing, interface: "en0", country: "", reason: "", path: agent.path ?? "")
        }
        try await store.append(log: [entry("api.anthropic.com", now), entry("registry.npmjs.org", now),
                                     entry("old.example", now.addingTimeInterval(-30 * 86_400))])
        let m = model(store)
        await m.start()
        let seen = await m.observedDomains(of: [agent], days: 7)
        #expect(Set(seen.map(\.domain)) == ["anthropic.com", "npmjs.org"])
        await m.stop()
    }
}
