import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor struct LogRuleTests {
    private func entry(app: String, host: String, ip: String) -> LogEntry {
        LogEntry(at: Date(), appID: app, appName: "Slack", action: .deny, host: host, ip: ip, port: 443,
                 transport: .tcp, direction: .outgoing, interface: "en0", country: "", reason: "Deny all")
    }

    @Test func aRuleCanBeStartedForADestinationTheHistoryNoLongerHolds() throws {
        let m = AppModel.preview
        m.groups = [RuleGroup(name: "My Rules")]
        m.connections = [Connection(app: T.slack, endpoint: Endpoint(host: "slack.com", ip: "203.0.113.1", port: 443, transport: .tcp),
                                    verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: ""))]
        let blocked = entry(app: T.slack.id, host: "example.org", ip: "203.0.113.9")
        let connection = try #require(m.connectionForNewRule(blocked))
        #expect(connection.app == T.slack && connection.endpoint.host == "example.org" && connection.endpoint.ip == "203.0.113.9")
        m.presentNewRuleEditor(for: connection)
        #expect(m.ruleEditorRequest?.rule.action == .allow && m.ruleEditorRequest?.isNew == true)
        #expect(m.connectionForNewRule(entry(app: "unknown.app", host: "example.org", ip: "203.0.113.9")) == nil)
    }
}

@MainActor struct AskStrictDraftTests {
    @Test func theEditorKeepsTheChoiceOnlyForARuleThatAsks() throws {
        var draft = RuleDraft(rule: Rule(action: .ask, condition: RuleCondition(), groupID: UUID()))
        draft.blocksUnlessAllowed = true
        #expect(try draft.build().get().blocksUnlessAllowed == true)
        draft.action = .deny
        #expect(try draft.build().get().blocksUnlessAllowed == nil)
    }
}

@MainActor struct AnyVersionDraftTests {
    @Test func anyVersionSavesThePatternWithoutAPin() throws {
        let ref = AppRef(name: "node", teamID: "TEAM000001", path: "/opt/homebrew/Cellar/node/22.1.0/bin/node", identifyBy: .path, pinnedHash: "abc")
        var draft = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(app: .app(ref)), groupID: UUID()))
        #expect(!draft.anyVersion)
        draft.anyVersion = true
        guard case .app(let saved) = try draft.build().get().condition.app else { Issue.record("no app"); return }
        #expect(saved.path == "/opt/homebrew/Cellar/node/*/bin/node" && saved.pinnedHash == nil)
        var again = RuleDraft(rule: try draft.build().get())
        #expect(again.anyVersion)
        again.anyVersion = false
        #expect((try? again.build().get()) == nil)

        var unsigned = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(app: .app(
            AppRef(name: "node", path: "/opt/homebrew/Cellar/node/22.1.0/bin/node", identifyBy: .path))), groupID: UUID()))
        unsigned.anyVersion = true
        #expect((try? unsigned.build().get()) == nil)
        unsigned.action = .deny
        #expect((try? unsigned.build().get()) != nil)
    }
}
