import ENGFCore
import Testing
@testable import ENGFUI

@MainActor @Suite("Text of a subscribed list") struct SubscribedSummaryTests {
    @Test func theOldNameGoesAndOtherTextsStay() {
        let old = Blocklist(name: "Old", summary: "A list you subscribed to. Egron downloads it again every week.", source: .imported(path: "test"), entries: [])
        #expect(AppModel.withCurrentSummary(old).summary == AppModel.subscribedSummary)
        let own = Blocklist(name: "Mine", summary: "My notes about Egron", source: .imported(path: "test"), entries: [])
        #expect(AppModel.withCurrentSummary(own) == own)
    }
}
