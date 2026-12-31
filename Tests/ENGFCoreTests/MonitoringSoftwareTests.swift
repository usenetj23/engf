import Testing
@testable import ENGFCore

@Suite("Monitoring software") struct MonitoringSoftwareTests {
    private func app(_ name: String, team: String?, identifier: String? = nil, bundle: String? = nil, kind: CodeSigning.Kind = .developerID) -> AppIdentity {
        AppIdentity(name: name, bundleID: bundle, path: "/Applications/\(name).app", signing: CodeSigning(kind: kind, teamID: team, identifier: identifier))
    }

    @Test func isToldByTheTeamOfAValidSignature() {
        #expect(MonitoringSoftware(app("falcond", team: "X9E956P446")) == MonitoringSoftware(name: "CrowdStrike Falcon", kind: .protection))
        #expect(MonitoringSoftware(app("JamfDaemon", team: "483DWKW443", identifier: "com.jamf.management.daemon"))?.kind == .management)
        #expect(MonitoringSoftware(app("Defender", team: "UBF8T346G9", bundle: "com.microsoft.wdav"))?.name == "Microsoft Defender")
        #expect(MonitoringSoftware(app("Code", team: "UBF8T346G9", identifier: "com.microsoft.VSCode")) == nil)
    }

    @Test func aCopiedNameOrIdentifierIsNotEnough() {
        #expect(MonitoringSoftware(app("CrowdStrike Falcon", team: nil, identifier: "com.crowdstrike.falcon.Agent", kind: .adHoc)) == nil)
        #expect(MonitoringSoftware(app("CrowdStrike Falcon", team: "X9E956P446", kind: .unsigned)) == nil)
        #expect(MonitoringSoftware(app("CrowdStrike Falcon", team: "X9E956P446", kind: .adHoc)) == nil)
        #expect(MonitoringSoftware(app("CrowdStrike Falcon", team: "ABCDE12345", identifier: "com.crowdstrike.falcon.Agent")) == nil)
    }

    @Test func aDevelopmentCertificateIsNotEnough() {
        var program = app("falcond", team: "X9E956P446")
        program.signing.isDevelopment = true
        #expect(MonitoringSoftware(program) == nil)
    }

    @Test(arguments: MonitoringSoftware.Kind.allCases) func everyKindSaysWhatItIsFor(kind: MonitoringSoftware.Kind) {
        let software = MonitoringSoftware(name: "Example", kind: kind)
        #expect(software.summary.hasPrefix("Example is ") && software.summary.contains(" can "))
        let polish = Localization.$taskLanguage.withValue("pl") { software.summary }
        #expect(polish.hasPrefix("Example to ") && polish.hasSuffix(".") && polish.contains(" może"), "\(polish)")
    }
}
