import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Temporary decisions") struct TemporaryDecisionTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.handle(.opened(T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1")))
        m.refreshConnections()
        return m
    }

    private func request(_ c: Connection) -> ConnectionRequest {
        ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
    }

    private func permanent(_ m: AppModel, _ action: RuleAction, server: ServerMatcher) throws {
        let group = try #require(m.defaultGroup)
        m.addRule(Rule(action: action, condition: RuleCondition(app: .app(T.slack.ref()), server: server, port: .single(443),
                                                              transport: .any, direction: .outgoing), groupID: group.id))
    }

    @Test(arguments: [(RuleAction.deny, RuleAction.allow), (.allow, .deny)], [false, true])
    func overridesAPermanentRuleForAWhile(actions: (RuleAction, RuleAction), topToBottom: Bool) throws {
        let m = try model()
        let c = try #require(m.connections.first)
        try permanent(m, actions.1, server: .host("wss.chat.example"))
        m.setTopToBottom(topToBottom)
        let rule = try #require(m.decideTemporarily(actions.0, for: c, .fiveMinutes))
        #expect(m.evaluateIgnoringPause(request(c))?.action == actions.0)
        guard case .until(let end) = rule.lifetime else { Issue.record("not timed"); return }
        #expect(abs(end.timeIntervalSinceNow - 300) < 5)
        m.clock = { Date().addingTimeInterval(301) }
        #expect(m.evaluateIgnoringPause(request(c))?.action == actions.1)
    }

    @Test func untilLogoutHasThatLifetime() throws {
        let m = try model()
        let c = try #require(m.connections.first)
        #expect(m.decideTemporarily(.deny, for: c, .untilLogout)?.lifetime == .untilLogout)
    }

    @Test func aSecondAnswerReplacesTheFirst() throws {
        let m = try model()
        let c = try #require(m.connections.first)
        m.decideTemporarily(.deny, for: c, .fiveMinutes)
        m.decideTemporarily(.allow, for: c, .fiveMinutes)
        #expect(m.temporaryDecisions.count == 1 && m.evaluateIgnoringPause(request(c))?.action == .allow)
    }

    @Test(arguments: [false, true])
    func denyingAnApplicationCoversItsAllowedServers(topToBottom: Bool) throws {
        let m = try model()
        let c = try #require(m.connections.first)
        try permanent(m, .allow, server: .host("wss.chat.example"))
        m.setTopToBottom(topToBottom)
        let rule = try #require(m.decideTemporarily(.deny, forApp: T.slack, .fiveMinutes))
        #expect(rule.condition.server == .any && rule.condition.direction == .both)
        #expect(m.evaluateIgnoringPause(request(c))?.action == .deny)
        m.deleteRule(rule.id)
        #expect(m.temporaryDecisions.isEmpty && m.evaluateIgnoringPause(request(c))?.action == .allow)
    }

    @Test func listsOnlyItsOwnRunningDecisions() throws {
        let m = try model()
        try permanent(m, .allow, server: .any)
        m.decideTemporarily(.deny, forApp: T.browser, .fiveMinutes)
        #expect(m.temporaryDecisions.count == 1)
        m.clock = { Date().addingTimeInterval(301) }
        #expect(m.temporaryDecisions.isEmpty)
    }

    @Test(arguments: [false, true])
    func allowingAnApplicationOverridesADenyForFiveMinutes(topToBottom: Bool) throws {
        let m = try model()
        let c = try #require(m.connections.first)
        try permanent(m, .deny, server: .host("wss.chat.example"))
        m.setTopToBottom(topToBottom)
        let rule = try #require(m.decideTemporarily(.allow, forApp: T.slack, .fiveMinutes))
        #expect(m.evaluateIgnoringPause(request(c))?.action == .allow)
        guard case .until(let end) = rule.lifetime else { Issue.record("not timed"); return }
        #expect(abs(end.timeIntervalSinceNow - 300) < 5)
        m.clock = { Date().addingTimeInterval(301) }
        #expect(m.evaluateIgnoringPause(request(c))?.action == .deny)
    }

    @Test func lockedSettingsRefuseAnAllowButNotADeny() throws {
        let m = try model()
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        #expect(m.isSettingsLocked)
        #expect(m.decideTemporarily(.allow, forApp: T.slack, .fiveMinutes) == nil)
        #expect(m.temporaryDecisions.isEmpty)
        #expect(m.decideTemporarily(.deny, forApp: T.slack, .fiveMinutes) != nil)
    }

    @Test func whileLockedAShorterDenyLeavesALongerOneInPlace() throws {
        let m = try model()
        let long = try #require(m.decideTemporarily(.deny, forApp: T.slack, .untilLogout))
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        let short = try #require(m.decideTemporarily(.deny, forApp: T.slack, .fiveMinutes))
        #expect(m.rule(id: long.id) != nil && m.rule(id: short.id) != nil)
        m.clock = { Date().addingTimeInterval(301) }
        #expect(m.temporaryDecisions.map(\.id) == [long.id], "the longer Deny still holds after the shorter one ended")
        m.unlockSettings()
        let replaced = try #require(m.decideTemporarily(.deny, forApp: T.slack, .fiveMinutes))
        #expect(m.rule(id: long.id) == nil && m.rule(id: replaced.id) != nil, "unlocked, the new decision replaces the old")
    }
}
