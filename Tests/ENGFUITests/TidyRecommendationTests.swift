import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Tidy Up recommendation") struct TidyRecommendationTests {
    @Test(arguments: [("keep", AIRecommendation.keep), ("disable", .disable), ("delete", .delete)])
    func readsTheStepForARule(word: String, expected: AIRecommendation) {
        let reply = AlertExplainer.parseReply("It is still in use.\nRECOMMENDATION: \(word)")

        #expect(reply.recommendation == expected)
        #expect(reply.text == "It is still in use.")
    }

    @Test func aRuleByPathIsNotCalledUnsigned() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        let group = try #require(m.defaultGroup)
        let ref = AppRef(name: "mDNSResponder", bundleID: nil, path: "/usr/sbin/mDNSResponder", identifyBy: .path)
        let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(ref)), groupID: group.id)))
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(ref), server: .host("a.example")), groupID: group.id))

        #expect(!m.tidyAdvice(for: rule).reasons.contains { $0.localizedCaseInsensitiveContains("not signed") })
    }
}
