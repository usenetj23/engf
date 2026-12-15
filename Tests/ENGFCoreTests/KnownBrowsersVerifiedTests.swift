import Testing
@testable import ENGFCore

struct KnownBrowsersVerifiedTests {
    private func browser(_ bundleID: String, _ signing: CodeSigning) -> AppIdentity {
        AppIdentity(name: "Browser", bundleID: bundleID, path: "/Applications/Browser.app", signing: signing)
    }

    @Test func aKnownBrowserWithoutATeamEntryNeedsADeveloperIDSignature() {
        #expect(KnownBrowsers.isVerifiedBrowser(browser("com.brave.Browser", CodeSigning(kind: .developerID, teamID: "TEAMBRAVE1"))))
        #expect(!KnownBrowsers.isVerifiedBrowser(browser("com.brave.Browser", .adHoc)))
    }

    @Test func aBrowserWithATeamEntryNeedsThatTeam() {
        #expect(KnownBrowsers.isVerifiedBrowser(browser("com.google.Chrome", CodeSigning(kind: .developerID, teamID: "EQHXZ8M8AV"))))
        #expect(!KnownBrowsers.isVerifiedBrowser(browser("com.google.Chrome", CodeSigning(kind: .developerID, teamID: "OTHERTEAM1"))))
    }

    @Test func anUnknownAppIsNeverABrowserHowever() {
        #expect(!KnownBrowsers.isVerifiedBrowser(browser("com.example.notabrowser", CodeSigning(kind: .developerID, teamID: "TEAMX00001"))))
    }
}
