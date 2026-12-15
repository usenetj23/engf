import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Tidy Up findings") @MainActor struct TidyUpFindingsTests {
    private let group = RuleGroup(name: "Mine")
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func rule(_ action: RuleAction, app: AppMatcher = .any, server: ServerMatcher = .any, priority: Bool = false,
                      lastMatched: Date? = nil) -> Rule {
        var rule = Rule(action: action, condition: RuleCondition(app: app, server: server), groupID: group.id)
        rule.isPriority = priority
        rule.lastMatchedAt = lastMatched
        return rule
    }

    private func findings(_ rules: [Rule], unusedAfterDays: Int = 90) -> [UUID: RuleSuggestionKind] {
        let found = RuleAnalyzer.suggestions(rules: rules, groups: [group], now: now, appInstalled: { _ in true },
                                             unusedAfterDays: unusedAfterDays)
        return Dictionary(found.map { ($0.ruleID, $0.kind) }, uniquingKeysWith: { first, _ in first })
    }

    @Test func allowingWhateverIsAtAPathIsReported() {
        let tool = AppRef(name: "tool", path: "/opt/homebrew/bin/tool", identifyBy: .path)
        let system = AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path)
        var pinned = tool
        pinned.pinnedHash = "ab"
        let open = rule(.allow, app: .app(tool), server: .host("a.example"))
        let safe = rule(.allow, app: .app(system), server: .host("b.example"))
        let deny = rule(.deny, app: .app(tool), server: .host("c.example"))
        #expect(findings([open, safe, deny]) == [open.id: .noIdentityCheck])
        #expect(RuleAnalyzer.suggestions(rules: [rule(.allow, app: .app(pinned))], groups: [group], now: now, appInstalled: { _ in true },
                                         codeHashes: { _ in ["ab"] }).isEmpty)
    }

    @Test func aPriorityWithNothingToBeatIsReported() {
        let lone = rule(.allow, server: .host("a.example"), priority: true)
        let other = rule(.deny, server: .host("b.example"))
        #expect(findings([lone, other]) == [lone.id: .idlePriority])
        let narrow = rule(.deny, app: .app(AppRef(name: "x", bundleID: "org.example.x")), server: .host("a.example"))
        #expect(findings([lone, narrow])[lone.id] == nil)
    }

    @Test func theUnusedPeriodIsChosen() {
        let quiet = rule(.deny, server: .host("a.example"), lastMatched: now.addingTimeInterval(-40 * 86_400))
        #expect(findings([quiet]).isEmpty)
        #expect(findings([quiet], unusedAfterDays: 30) == [quiet.id: .unused])
    }

    @Test func anEndedTemporaryRuleCanBeBroughtBack() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        var temporary = rule(.allow, server: .host("a.example"))
        temporary.lifetime = RuleLifetime.until(.distantPast)
        model.keepEnded([temporary, rule(.deny)])
        #expect(model.endedRules.map(\.id) == [temporary.id])
        model.restoreEndedRule(temporary.id)
        #expect(model.endedRules.isEmpty)
        #expect(model.rules.contains { $0.condition == temporary.condition && $0.lifetime == .forever })
    }
}
