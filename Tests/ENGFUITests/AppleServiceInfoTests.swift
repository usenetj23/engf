import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Apple service information") struct AppleServiceInfoTests {

    private func rule(server: ServerMatcher, app: AppMatcher = .any) -> Rule {
        Rule(id: UUID(), name: "r", notes: "", action: .allow,
             condition: RuleCondition(app: app, server: server),
             isEnabled: true, groupID: UUID())
    }

    @Test func appleServicesRulesShowTheWholeCatalog() {
        let infos = AppleServiceInfo.infos(matching: rule(server: .any, app: .appleServices))
        #expect(infos.count == AppleServiceInfo.entries.count)
    }

    @Test func domainRulesShowCoveredEntries() {
        let infos = AppleServiceInfo.infos(matching: rule(server: .domain("apple.com")))
        #expect(!infos.isEmpty)
        for info in infos {
            #expect(info.domains.contains { $0 == "apple.com" || $0.hasSuffix(".apple.com") })
        }
        #expect(!infos.contains { $0.domains.contains("mask-api.icloud.com") })
    }

    @Test func hostRulesShowOnlyThatHost() {
        let infos = AppleServiceInfo.infos(matching: rule(server: .host("albert.apple.com")))
        #expect(!infos.isEmpty)
        for info in infos { #expect(info.domains.contains("albert.apple.com")) }
    }

    @Test func otherServersShowNothing() {
        #expect(AppleServiceInfo.infos(matching: rule(server: .any)).isEmpty)
        #expect(AppleServiceInfo.infos(matching: rule(server: .cidr(CIDR("10.0.0.0/8")!))).isEmpty)
        #expect(AppleServiceInfo.infos(matching: rule(server: .domain("notapple.com"))).isEmpty)
    }
}