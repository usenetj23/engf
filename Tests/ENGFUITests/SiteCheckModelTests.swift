import Testing
@testable import ENGFUI

@MainActor
@Suite("Site check input") struct SiteCheckModelTests {
    @Test func reducesWhatWasTypedToAHost() {
        #expect(SiteCheckModel.normalize("https://Example.org:8443/path?q=1") == "example.org")
        #expect(SiteCheckModel.normalize("  example.org. ") == "example.org")
        #expect(SiteCheckModel.normalize("203.0.113.5") == "203.0.113.5")
        #expect(SiteCheckModel.normalize("203.0.113.5:80") == "203.0.113.5")
        #expect(SiteCheckModel.normalize("[2001:db8::1]") == "2001:db8::1")
        #expect(SiteCheckModel.normalize("not a host") == nil)
        #expect(SiteCheckModel.normalize("") == nil)
    }
}
