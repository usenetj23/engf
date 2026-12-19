import Testing
@testable import ENGFUI

@MainActor
@Suite("Legal notice") struct LegalNoticeTests {
    @Test func firstRunShowsTheNoticeRightAfterTheWelcome() {
        for fresh in [true, false] {
            let pages = OnboardingSheet.pages(freshInstall: fresh)
            #expect(pages.first == .welcome)
            #expect(pages.dropFirst().first == .notice)
        }
    }

    @Test func noticeSaysThereIsNoGuaranteeAndNoWarranty() {
        let text = LegalNotice.paragraphs.joined(separator: " ").lowercased()
        #expect(text.contains("as is"))
        #expect(text.contains("does not guarantee"))
        #expect(text.contains("not liable"))
        #expect(text.contains("sections 15 and 16"))
    }

    @Test func benchmarkSourceSaysItIsNotEndorsed() {
        #expect(LegalNotice.benchmarkSource.contains("not affiliated with or endorsed by the Center for Internet Security"))
    }

    @Test func noticeFollowsTheTextRules() {
        let text = LegalNotice.paragraphs.joined() + LegalNotice.benchmarkSource
        for banned in ["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"] { #expect(!text.contains(banned)) }
    }
}
