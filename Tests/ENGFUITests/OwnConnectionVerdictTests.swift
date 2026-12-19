import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor struct OwnConnectionVerdictTests {
    @Test func nothingHoldsEnGFWhileTheFilterIsNotActive() {
        let m = AppModel.preview
        for status in [FilterStatus.off, .monitoringOnly, .unavailable(reason: "Filter extension not installed")] {
            m.status = status
            #expect(m.ownConnectionVerdict()("www.example.org", nil, 443) == nil)
        }
    }

    @Test func eNGFsOwnConnectionIsJudgedByTheRulesLikeAnyOther() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.status = .active
        m.groups = [RuleGroup(name: "My Rules")]
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("blocked.example")), groupID: m.groups[0].id))
        let verdict = m.ownConnectionVerdict()("blocked.example", nil, 443)
        #expect(verdict?.action == .deny, "\(String(describing: verdict))")
        #expect(m.ownConnectionVerdict()("other.example", nil, 443)?.action != .deny)
    }
}
