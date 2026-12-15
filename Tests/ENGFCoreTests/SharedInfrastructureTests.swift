import Testing
import Foundation
@testable import ENGFCore

@Suite("Shared infrastructure and generated names")
struct SharedInfrastructureTests {
    @Test("Provider generated names under cloud and CDN suffixes are not generated domains", arguments: [
        "onedriveclucprodbn20046.blob.core.windows.net",
        "192804-ipv4mte.gr.global.aa-rt.sharepoint.com",
        "rr3---sn-4g5e6nzl.googlevideo.com",
        "d1f2h3j5k7q9x2.cloudfront.net",
        "e1234.a.akamaiedge.net",
        "ec2-3-120-4-5.eu-central-1.compute.amazonaws.com",
        "a1b2c3d4e5f6a7b8.fastly.net",
        "9f86d081884c7d659a2feaa0c55ad015.azureedge.net",
        "lhr25s34-in-f14.1e100.net",
    ])
    func cloudNamesAreQuiet(host: String) {
        #expect(DGADetector.score(host: host) == nil)
    }

    @Test("The same shapes under an unknown suffix still flag, and a suffix lookalike does not hide them")
    func realGeneratedNamesStillFlag() {
        #expect(DGADetector.score(host: "xkqzrtvplmwhbnc.com") != nil)
        #expect(DGADetector.score(host: "mail.xkqzrtvplmwhbnc.com") != nil)
        #expect(!SharedInfrastructure.isCloudEdgeHost("evilsharepoint.com"))
        #expect(SharedInfrastructure.isCloudEdgeHost("tenant.sharepoint.com"))
    }

    @Test("A generated name a customer picked on a hosting suffix flags; a worded one and provider names do not")
    func tenantLabels() {
        #expect(DGADetector.score(host: "xkqzrtvplmwq.workers.dev")?.label == "xkqzrtvplmwq")
        #expect(DGADetector.score(host: "api.xkqzrtvplmwq.workers.dev") != nil)
        #expect(DGADetector.score(host: "xkqzrtvplmwq.github.io") != nil)
        #expect(DGADetector.score(host: "a1b2c3d4e5f6.myblog.pages.dev") == nil)
        #expect(DGADetector.score(host: "documentation.github.io") == nil)
        #expect(DGADetector.score(host: "pub-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d.r2.dev") == nil)
    }

    @Test("Usage types are read from the real AbuseIPDB detail lines")
    func usageTypes() {
        #expect(SharedInfrastructure.usageTypes(in: "confidence 62%, 14 reports, GitHub, Inc., Content Delivery Network") == [.contentDelivery])
        #expect(SharedInfrastructure.usageTypes(in: "confidence 80%, 3 reports, Amazon Technologies Inc., Data Center/Web Hosting/Transit") == [.hosting])
        #expect(SharedInfrastructure.usageTypes(in: "confidence 55%, 9 reports, Google LLC, Data Center / Web Hosting / Transit") == [.hosting])
        #expect(SharedInfrastructure.usageTypes(in: "confidence 90%, 200 reports, Some ISP, Fixed Line ISP").isEmpty)
        #expect(SharedInfrastructure.usageTypes(in: "confidence 90%, 200 reports").isEmpty)
        #expect(SharedInfrastructure.usageTypes(in: "").isEmpty)
    }

    @Test("Known shared addresses")
    func sharedAddresses() {
        #expect(SharedInfrastructure.isSharedAddress("185.199.108.153"))
        #expect(SharedInfrastructure.isSharedAddress("185.199.111.153"))
        #expect(!SharedInfrastructure.isSharedAddress("185.199.112.1"))
        #expect(SharedInfrastructure.isSharedAddress("34.107.243.93"))
        #expect(SharedInfrastructure.isSharedAddress("151.101.1.69"))
        #expect(!SharedInfrastructure.isSharedAddress("63.176.8.218"))
        #expect(!SharedInfrastructure.isSharedAddress("not an address"))
    }

    @Test("Own traffic needs the bundle identifier and the signature of eNGF's team")
    func ownTraffic() {
        let team = "TEAM123456", signed = CodeSigning(kind: .developerID, teamID: team)
        let own = AppIdentity(name: "eNGF", bundleID: FilterIPC.appBundleID, path: "/Applications/eNGF.app", signing: signed)
        let ext = AppIdentity(name: "f", bundleID: FilterIPC.extensionBundleID, path: "/x", signing: signed)
        let other = AppIdentity(name: "Chrome", bundleID: "com.google.Chrome", path: "/y", signing: signed)
        let lookalike = AppIdentity(name: "z", bundleID: FilterIPC.appBundleID + "x", path: "/z", signing: signed)
        let copied = AppIdentity(name: "eNGF", bundleID: FilterIPC.appBundleID, path: "/tmp/eNGF.app", signing: CodeSigning(kind: .adHoc))
        let otherTeam = AppIdentity(name: "eNGF", bundleID: FilterIPC.appBundleID, path: "/x", signing: CodeSigning(kind: .developerID, teamID: "OTHERTEAM1"))
        #expect(SharedInfrastructure.isOwnTraffic(own, ownTeamID: team))
        #expect(SharedInfrastructure.isOwnTraffic(ext, ownTeamID: team))
        #expect(!SharedInfrastructure.isOwnTraffic(other, ownTeamID: team))
        #expect(!SharedInfrastructure.isOwnTraffic(lookalike, ownTeamID: team))
        #expect(!SharedInfrastructure.isOwnTraffic(copied, ownTeamID: team))
        #expect(!SharedInfrastructure.isOwnTraffic(otherTeam, ownTeamID: team))
        #expect(!SharedInfrastructure.isOwnTraffic(own, ownTeamID: nil))
    }

    @Test("A copied resolver identifier is not the system resolver")
    func spoofedResolver() {
        let real = AppIdentity(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder", signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.mDNSResponder"))
        let fake = AppIdentity(name: "x", path: "/tmp/x", signing: CodeSigning(kind: .adHoc, identifier: "com.apple.mDNSResponder"))
        #expect(DirectDNS.isSystemOrOwn(real, ownBundleID: FilterIPC.appBundleID, ownTeamID: nil))
        #expect(!DirectDNS.isSystemOrOwn(fake, ownBundleID: FilterIPC.appBundleID, ownTeamID: nil))
    }
}
