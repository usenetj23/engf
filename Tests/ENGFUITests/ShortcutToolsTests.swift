import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Shortcuts exit country and site check") struct ShortcutToolsTests {
    private func model(reading: Bool = true) -> AppModel {
        let m = T.model()
        m.updateSettings { $0.shortcutsMayReadConnections = reading }
        return m
    }

    @Test func exitCountryNeedsReading() {
        #expect(throws: ShortcutError.readingNotAllowed) { try model(reading: false).shortcutExitCountry() }
    }

    @Test func exitCountrySaysWhenNoRuleUsesIt() throws {
        #expect(try model().shortcutExitCountry() == "Not used, no rule has an exit country")
    }

    @Test func siteCheckNeedsReading() async {
        await #expect(throws: ShortcutError.readingNotAllowed) { try await model(reading: false).shortcutSiteCheck(host: "example.com") }
    }

    @Test func siteCheckRefusesWhatIsNotAHost() async {
        let m = model()
        for bad in ["", "   ", "not a host", "http://", "exa mple.com"] {
            await #expect(throws: ShortcutError.badValue) { try await m.shortcutSiteCheck(host: bad) }
        }
    }

    @Test func siteCheckHostIsNormalizedLikeTheTool() {
        #expect(AppModel.shortcutSiteHost("https://Example.com:8443/path?q=1") == "example.com")
        #expect(AppModel.shortcutSiteHost("not a host") == nil)
    }
}
