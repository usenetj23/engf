import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Service links") struct ServiceLinksTests {
    @Test func everyServiceThatNeedsAKeyHasASecureAddressForIt() {
        var links = ThreatIntelProvider.allCases.filter { $0 != .none }.map { ServiceLinks.of($0) }
        links += AIProvider.allCases.filter(\.needsKey).map { ServiceLinks.of($0) }
        links += [ServiceLinks.shodan, ServiceLinks.censys, ServiceLinks.urlscan, ServiceLinks.openHash]
        for link in links {
            let urls = [link?.account?.url, link?.key?.url].compactMap { $0 }
            #expect(!urls.isEmpty && urls.allSatisfy { URL(string: $0)?.scheme == "https" })
        }
    }

    @Test func changingTheReputationProviderNeverGivesItTheKeyOfAnother() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.isLoaded = true
        m.chooseThreatProvider(.virustotal)
        m.updateSettings(by: .user) { $0.threatIntelAPIKey = "key-of-the-first" }
        m.chooseThreatProvider(.virustotal)
        #expect(m.settings.threatIntelAPIKey == "key-of-the-first")
        m.chooseThreatProvider(.abuseipdb)
        #expect(m.settings.threatIntelAPIKey.isEmpty)
        m.chooseThreatProvider(.virustotal)
        #expect(m.settings.threatIntelAPIKey == "key-of-the-first")
    }
}
