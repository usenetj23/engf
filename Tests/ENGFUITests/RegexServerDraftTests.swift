import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Regex server in the rule editor") struct RegexServerDraftTests {
    private var draft: RuleDraft {
        var draft = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(), groupID: UUID()))
        draft.serverKind = .regex
        return draft
    }

    @Test func aValidPatternBecomesTheRulesServer() throws {
        var draft = draft
        draft.serverText = #"  cdn[0-9]+\.example\.com "#
        #expect(try draft.build().get().condition.server == .regex(#"cdn[0-9]+\.example\.com"#))
    }

    @Test func anInvalidOrEmptyPatternIsRefused() {
        var draft = draft
        for text in ["", "(unclosed"] {
            draft.serverText = text
            #expect(throws: DraftErrors.self) { try draft.build().get() }
        }
    }

    @Test func anExistingRegexRuleOpensAsOne() {
        let rule = Rule(action: .deny, condition: RuleCondition(server: .regex("a.*")), groupID: UUID())
        let draft = RuleDraft(rule: rule)
        #expect(draft.serverKind == .regex)
        #expect(draft.serverText == "a.*")
    }
}
