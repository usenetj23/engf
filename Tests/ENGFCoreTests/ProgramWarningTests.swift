import Foundation
import Testing
@testable import ENGFCore

@Suite("Alert warnings") struct ProgramWarningTests {
    private func app(_ path: String, _ signing: CodeSigning = .developer("Acme", team: "T1")) -> AppIdentity {
        AppIdentity(name: "Tool", path: path, signing: signing)
    }

    @Test func aSignedApplicationInItsPlaceRaisesNothing() {
        #expect(ProgramWarning.of(app("/Applications/A.app/Contents/MacOS/A"), host: "api.example.com").isEmpty)
    }

    @Test func translocated() {
        let path = "/private/var/folders/ab/cd/T/AppTranslocation/1234/d/A.app/Contents/MacOS/A"
        #expect(ProgramWarning.of(app(path), host: nil) == [.translocated])
    }

    @Test(arguments: ["/private/tmp/x", "/tmp/x", "/Users/someone/Downloads/x", "/private/var/folders/ab/T/x"])
    func unverifiedFromATemporaryPlace(path: String) {
        #expect(ProgramWarning.of(app(path, .adHoc), host: nil) == [.temporaryLocation])
        #expect(ProgramWarning.of(app(path), host: nil).isEmpty)
    }

    @Test func aSignatureThatDoesNotValidateIsNotJustUnsigned() {
        let broken = CodeSigning(kind: .unsigned, signerName: "Acme", cdhash: "ab")
        #expect(ProgramWarning.of(app("/Applications/x", broken), host: nil) == [.brokenSignature])
        #expect(ProgramWarning.of(app("/Applications/x", CodeSigning(kind: .unsigned)), host: nil).isEmpty)
    }

    @Test func developmentCertificate() {
        var signing = CodeSigning.developer("Someone", team: "T1")
        signing.isDevelopment = true
        #expect(ProgramWarning.of(app("/Applications/x", signing), host: nil) == [.developmentCertificate])
    }

    @Test func internationalNameShowsBothForms() {
        #expect(ProgramWarning.of(app("/Applications/x"), host: "www.xn--bcher-kva.example")
                == [.internationalName(unicode: "www.bücher.example", ascii: "www.xn--bcher-kva.example", mixesAlphabets: false)])
    }

    @Test func aNameMixingAlphabetsIsSaidSo() {
        let found = ProgramWarning.of(app("/Applications/x"), host: "xn--pple-43d.com")
        #expect(found == [.internationalName(unicode: "\u{0430}pple.com", ascii: "xn--pple-43d.com", mixesAlphabets: true)])
    }

    @Test func charactersThatReorderTextAreNotShown() {
        let found = ProgramWarning.of(app("/Applications/x"), host: "xn--paypal-dm0c.com")
        #expect(found == [.internationalName(unicode: "pay\u{FFFD}pal.com", ascii: "xn--paypal-dm0c.com", mixesAlphabets: false)])
    }

    @Test(arguments: [("bcher-kva", "bücher"), ("mnchen-3ya", "münchen"), ("pple-43d", "\u{0430}pple"), ("80ak6aa92e", "\u{0430}\u{0440}\u{0440}\u{04CF}\u{0435}")])
    func punycode(encoded: String, decoded: String) { #expect(Punycode.decode(encoded) == decoded) }

    @Test(arguments: ["", "-", "a-!!", "zzzzzzzzzzzz", String(repeating: "a", count: 200)])
    func hostileLabelsDoNotCrash(label: String) { _ = Punycode.decode(label) }

    @Test func aProgramThatCouldNotBeReadSaysSo() {
        let unreadable = AppIdentity(name: "mystery", path: "", signing: CodeSigning(kind: .unsigned), id: "process:mystery")
        #expect(ProgramWarning.of(unreadable, host: nil) == [.unreadableProgram])
        #expect(ProgramWarning.unreadableProgram.text.contains("could not read"))
    }

    @Test func unsignedLibrariesBecomeOneWarningNamingTheFirst() {
        #expect(ProgramWarning.unsignedLibraries([]) == nil)
        #expect(ProgramWarning.unsignedLibraries(["/Users/me/Evil.dylib"]) == .unsignedLibrary(name: "Evil.dylib", others: 0))
        let many = ProgramWarning.unsignedLibraries(["/a/One.dylib", "/b/Two.dylib", "/c/Three.dylib"])
        #expect(many == .unsignedLibrary(name: "One.dylib", others: 2))
        #expect(many?.text.contains("3 libraries") == true)
    }

    @Test func aLibraryNameCannotHideTheText() {
        let warning = ProgramWarning.unsignedLibraries(["/x/a\u{202E}b.dylib"])
        guard case .unsignedLibrary(let name, _) = warning else { Issue.record("no warning"); return }
        #expect(!name.unicodeScalars.contains { $0.value == 0x202E })
    }
}
