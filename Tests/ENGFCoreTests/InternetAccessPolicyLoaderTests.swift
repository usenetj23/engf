import Foundation
import Testing
@testable import ENGFCore

@Suite("Internet Access Policy loader") struct InternetAccessPolicyLoaderTests {
    private func fakeBundle(policy: String) throws -> URL {
        let bundle = FileManager.default.temporaryDirectory.appendingPathComponent("iap-\(UUID().uuidString).app")
        let resources = bundle.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        try Data(policy.utf8).write(to: resources.appendingPathComponent("InternetAccessPolicy.json"))
        return bundle
    }

    @Test func anUnsignedBundlesPolicyIsIgnored() throws {
        let bundle = try fakeBundle(policy: #"{"ApplicationDescription":"x","Connections":[{"Host":"a.example","Purpose":"p"}]}"#)
        defer { try? FileManager.default.removeItem(at: bundle) }
        #expect(!InternetAccessPolicyLoader.isSignedByADeveloper(bundle))
        #expect(InternetAccessPolicyLoader.load(bundle: bundle) == nil)
    }

    @Test func aSystemApplicationCountsAsSigned() {
        #expect(InternetAccessPolicyLoader.isSignedByADeveloper(URL(fileURLWithPath: "/System/Applications/Calculator.app")))
    }

    @Test func aBundleWithoutAPolicyGivesNone() {
        #expect(InternetAccessPolicyLoader.load(bundle: URL(fileURLWithPath: "/System/Applications/Calculator.app")) == nil)
    }

    @Test func translationsReplaceKeysAndKeepTheRest() throws {
        let p = try #require(InternetAccessPolicy(data: Data(#"{"ApplicationDescription":"KEY_DESC","Connections":[{"Host":"a.example","Purpose":"KEY_P","DenyConsequences":"plain"}]}"#.utf8)))
        let translated = p.localized { $0 == "KEY_DESC" ? "Opis" : $0 == "KEY_P" ? "Cel" : $0 }
        #expect(translated.applicationDescription == "Opis" && translated.connections[0].purpose == "Cel" && translated.connections[0].denyConsequences == "plain")
    }
}
