import Foundation
import Testing
@testable import ENGFCore

@Suite("LuLu import") struct LuLuImportTests {
    static let fixture = Data(#"""
    {
      "com.example.app:Developer ID Application: Example (ABCDE12345)": [
        {"key":"k","uuid":"1","path":"/Applications/Example.app/Contents/MacOS/Example","name":"Example",
         "endpointAddr":"api.example.com","endpointPort":"443","isEndpointAddrRegex":0,"type":3,"scope":1,"action":1,
         "csInfo":{"signatureIdentifier":"com.example.app","signatureSigner":3,
                   "signatureAuthorities":["Developer ID Application: Example (ABCDE12345)","Developer ID Certification Authority"]}},
        {"key":"k","uuid":"2","path":"/Applications/Example.app/Contents/MacOS/Example","name":"Example",
         "endpointAddr":"*.ads.example.com","endpointPort":"*","isEndpointAddrRegex":3,"type":3,"scope":1,"action":0,"isDisabled":1},
        {"key":"k","uuid":"3","path":"/Applications/Example.app/Contents/MacOS/Example","name":"Example",
         "endpointAddr":"ads[0-9]+","endpointPort":"*","isEndpointAddrRegex":1,"type":3,"scope":1,"action":0}
      ],
      "com.apple.mDNSResponder": [
        {"key":"a","uuid":"4","path":"/usr/sbin/mDNSResponder","name":"mDNSResponder",
         "endpointAddr":"*","endpointPort":"*","type":0,"scope":0,"action":1}
      ]
    }
    """#.utf8)

    @Test func mapsUserRulesAndLeavesOutWhatCannotBeKept() throws {
        #expect(RuleFileImport.looksLikeRuleFile(Self.fixture))
        let result = try RuleFileImport.parse(Self.fixture)

        #expect(result.rules.count == 2)
        #expect(result.skippedRules == 2)
        let allow = try #require(result.rules.first { $0.action == .allow })
        #expect(allow.condition.server == .host("api.example.com"))
        #expect(allow.condition.port == .single(443))
        guard case .app(let signed) = allow.condition.app else { Issue.record("no app"); return }
        #expect(signed.identifyBy == .signature && signed.bundleID == "com.example.app" && signed.teamID == "ABCDE12345")

        let deny = try #require(result.rules.first { $0.action == .deny })
        #expect(!deny.isEnabled)
        #expect(deny.condition.server == .domain("ads.example.com"))
        guard case .app(let byPath) = deny.condition.app else { Issue.record("no app"); return }
        #expect(byPath.identifyBy == .path)
    }

    @Test func otherJSONIsNotTakenForAnExport() {
        #expect(!RuleFileImport.looksLikeRuleFile(Data(#"{"version":3,"rules":[],"groups":[]}"#.utf8)))
    }
}
