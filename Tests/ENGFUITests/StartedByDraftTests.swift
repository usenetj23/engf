import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Choosing who started a program") struct StartedByDraftTests {
    private var draft: RuleDraft {
        var draft = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(), groupID: UUID()))
        draft.codeHash = { _ in "abc123" }
        return draft
    }

    @Test func aStarterKnownByPathIsPinnedToTheProgramAtThatPath() throws {
        var draft = draft
        draft.chooseStarter(AppRef(name: "tool", path: "/usr/local/bin/tool", identifyBy: .path))
        #expect(try draft.build().get().condition.via?.pinnedHash == "abc123")
    }

    @Test func aStarterKnownBySignatureIsNotPinned() throws {
        var draft = draft
        draft.chooseStarter(AppRef(name: "Terminal", bundleID: "com.apple.Terminal", identifyBy: .signature))
        #expect(try draft.build().get().condition.via?.pinnedHash == nil)
    }
}
