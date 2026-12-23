import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Rule sounds") @MainActor struct RuleSoundTests {
    @Test func aMatchPlaysTheRulesSoundOnceForABurst() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        var played: [String] = []
        model.ruleSound = { played.append($0) }
        var rule = Rule(action: .pass, condition: RuleCondition(), groupID: UUID())
        rule.extras = RuleExtras(sound: "Glass")
        #expect(rule.extras?.isEmpty == false)
        #expect(SystemSounds.names.contains("Glass"))
        let group = RuleGroup(name: "Mine")
        rule.groupID = group.id
        model.groups = [group]
        model.rules = [rule]
        let app = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)
        let connection = Connection(app: app, endpoint: Endpoint(host: "example.com", ip: "93.184.216.34", port: 443, transport: .tcp),
                                    direction: .outgoing, verdict: Verdict(action: .allow, source: .incomingDefault, reason: ""))
        var old = connection
        old.lastSeen = Date().addingTimeInterval(-3_600)
        model.runExtras(for: old)
        #expect(played.isEmpty, "decided while eNGF was closed")
        model.runExtras(for: connection)
        model.runExtras(for: connection)
        #expect(played == ["Glass"])
    }
}
