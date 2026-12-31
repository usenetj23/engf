import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Tidy Up") struct TidyUpModelTests {
    private let group = RuleGroup(name: "My Rules")
    private let app = AppRef(name: "Chat", bundleID: "com.example.chat", teamID: "TEAM", path: "/Applications/Chat.app", identifyBy: .signature)

    private func rule(_ action: RuleAction, _ server: ServerMatcher) -> Rule {
        Rule(action: action, condition: RuleCondition(app: .app(app), server: server), groupID: group.id)
    }

    private func model(_ rules: [Rule]) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.appInstalled = { _ in true }
        m.groups = [group]
        m.rules = rules
        return m
    }

    @Test func anApplicationMovedElsewhereCountsAsInstalledOnlyByItsSignature() {
        func ref(_ bundleID: String?, _ identifyBy: IdentifyBy) -> AppRef {
            AppRef(name: "TextEdit", bundleID: bundleID, path: "/nowhere/TextEdit.app/Contents/MacOS/TextEdit", identifyBy: identifyBy)
        }
        #expect(AppModel.isAppInstalled(ref("com.apple.TextEdit", .signature)))
        #expect(!AppModel.isAppInstalled(ref("com.apple.TextEdit", .path)))
        #expect(!AppModel.isAppInstalled(ref("com.example.not-there", .signature)))
        #expect(!AppModel.isAppInstalled(ref(nil, .signature)))
    }

    @Test func aRedundantRuleIsToBeDeletedAndNamesItsCover() throws {
        let broad = rule(.allow, .any), narrow = rule(.allow, .host("api.example.com"))
        let m = try model([broad, narrow])
        let finding = try #require(m.ruleSuggestions.first)
        #expect(finding.ruleID == narrow.id && finding.coveredBy == broad.id)
        #expect(m.tidyStep(for: finding.kind) == .delete)
    }

    @Test func anUnusedRuleIsToBeTurnedOffAndAChangedProgramReviewed() throws {
        let m = try model([])
        #expect(m.tidyStep(for: .unused) == .turnOff)
        #expect(m.tidyStep(for: .programChanged) == .review)
        #expect(m.tidyStep(for: .appMissing) == .delete)
    }

    @Test func theSuggestionDoesNotLearnFromTheRuleItJudges() throws {
        let only = rule(.deny, .host("ads.example.com"))
        let m = try model([only])
        #expect(m.tidyAdvice(for: only).recommendation == nil, "its own answer is no evidence")
    }

    @Test func factsForTheModelDescribeTheRuleAndItsCover() throws {
        let broad = rule(.allow, .any), narrow = rule(.allow, .host("api.example.com"))
        let m = try model([broad, narrow])
        let facts = m.ruleFacts(narrow, finding: try #require(m.ruleSuggestions.first))
        #expect(facts.contains("api.example.com") && facts.contains("Chat") && facts.contains("Covered by"))
        #expect(!facts.contains("/Applications/Chat.app"), "paths are not sent")
    }

    @Test func theAuditReadsTheLastAnalysisAndRunsItOnlyWhenNoneRan() throws {
        let broad = rule(.allow, .any), narrow = rule(.allow, .host("api.example.com"))
        let m = try model([broad, narrow])
        #expect(m.lastRuleSuggestions == nil)
        let first = m.auditPosture(now: Date()).ruleReview
        #expect(first.rules == 1 && first.findings == ["Redundant 1"])
        m.lastRuleSuggestions = []
        #expect(m.auditPosture(now: Date()).ruleReview.rules == 0)
    }

    @Test func aDeletedRuleLeavesTheCountWithoutANewAnalysis() throws {
        let broad = rule(.allow, .any), narrow = rule(.allow, .host("api.example.com"))
        let m = try model([broad, narrow])
        #expect(m.auditPosture(now: Date()).ruleReview.rules == 1)
        let stored = m.lastRuleSuggestions
        m.rules.removeAll { $0.id == narrow.id }
        m.lastRuleSuggestions = stored
        let review = m.auditPosture(now: Date()).ruleReview
        #expect(review.rules == 0 && review.findings.isEmpty)
    }
}
