import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct AlertScopeTests {
    private let alert = PendingAlert(app: AppIdentity(name: "git", path: "/usr/local/bin/git", signing: .adHoc),
                                     endpoint: Endpoint(host: "git.example.com", ip: "203.0.113.4", port: 443, transport: .tcp))

    @Test func aStarterLimitsTheRuleToProgramsItStarted() throws {
        var decision = AlertDecision(action: .allow)
        decision.starter = AppRef(name: "Terminal", bundleID: "com.apple.Terminal", identifyBy: .signature)
        let rule = try #require(decision.makeRule(for: alert, groupID: UUID()))
        #expect(rule.condition.via == decision.starter)
        #expect(decision.summary(for: alert).contains("when started by Terminal"))
    }

    @Test func onlyThisProfileGoesToAGroupNoOtherProfileUses() async throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator(), alertQueue: AlertQueue())
        let home = Profile(name: "Home", isFallback: true), work = Profile(name: "Work")
        m.profiles = [home, work]
        m.activeProfileID = work.id
        var decision = AlertDecision(action: .allow)
        decision.onlyThisProfile = true
        await m.resolveAlert(alert, decision: decision)
        let rule = try #require(m.rules.first)
        let group = try #require(m.group(id: rule.groupID))
        #expect(group.name == "Only in Work")
        #expect(m.profiles.filter { $0.enabledGroupIDs.contains(group.id) }.map(\.name) == ["Work"])
        await m.resolveAlert(PendingAlert(app: alert.app, endpoint: Endpoint(host: "other.example.com", ip: "203.0.113.5", port: 443,
                                                                             transport: .tcp)), decision: decision)
        #expect(m.groups.filter { $0.name == "Only in Work" }.count == 1)
    }
}
