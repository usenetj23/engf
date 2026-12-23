import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct BulkRuleEditTests {
    private func model(_ rules: [Rule]) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.rules = rules
        return m
    }

    private func rule(_ path: String, team: String? = "TEAM000001", action: RuleAction = .allow) -> Rule {
        Rule(action: action, condition: RuleCondition(app: .app(AppRef(name: "p", teamID: team, path: path, identifyBy: .path,
                                                                       pinnedHash: "abc"))), groupID: UUID())
    }

    @Test func onlyWhatWasChosenChangesAndOnlyInTheSelection() throws {
        let a = rule("/opt/a"), b = rule("/opt/b"), outside = rule("/opt/c")
        let m = try model([a, b, outside])
        var change = RuleBulkChange()
        change.action = .deny
        change.isEnabled = false
        #expect(m.apply(change, to: [a.id, b.id])?.isEmpty == true)
        #expect(m.rules.map(\.action) == [.deny, .deny, .allow])
        #expect(m.rules.map(\.isEnabled) == [false, false, true])
        #expect(m.rules[0].condition == a.condition)
    }

    @Test func anyVersionWidensEveryVersionedPathThatMayBeAllowed() throws {
        let signed = rule("/opt/claude/versions/2.1.341")
        let unsigned = rule("/opt/gh/2.106.1/bin/gh", team: nil)
        let plain = rule("/usr/local/bin/tool")
        let m = try model([signed, unsigned, plain])
        var change = RuleBulkChange()
        change.anyVersion = true
        #expect(m.apply(change, to: [signed.id, unsigned.id, plain.id])
                == ["Allowing any version needs a developer signature.", "Any version needs a path with a version in it."])
        guard case .app(let ref) = m.rules[0].condition.app else { Issue.record("no app"); return }
        #expect(ref.path == "/opt/claude/versions/*" && ref.pinnedHash == nil)
        #expect(m.rules[1].condition == unsigned.condition && m.rules[2].condition == plain.condition)
    }

    @Test func choicesThatDoNotFitARuleAreLeftOutAndCounted() throws {
        let allow = rule("/opt/a"), deny = rule("/opt/b", action: .deny)
        let m = try model([allow, deny])
        var change = RuleBulkChange()
        change.vpn = .some(.exempt)
        #expect(m.apply(change, to: [allow.id, deny.id]) == ["Allowed without VPN fits Allow rules only."])
        #expect(m.rules.map(\.vpn) == [.exempt, nil])
    }

    @Test func aRuleFollowingTheSignatureAlreadyMatchesAnyVersion() throws {
        let signed = Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: "w", bundleID: "com.example.w",
                                                                                    teamID: "TEAM000001", identifyBy: .signature))),
                          groupID: UUID())
        let m = try model([signed])
        var change = RuleBulkChange()
        change.anyVersion = true
        change.vpn = .some(.required)
        #expect(m.apply(change, to: [signed.id])?.isEmpty == true)
        #expect(m.rules[0].vpn == .required && m.rules[0].condition == signed.condition)
    }
}
