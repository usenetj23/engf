import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rules for the Mac's VPN") struct VPNRuleTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private let office = VPNServer(name: "Office", server: "203.0.113.7", ports: [500, 4500, 1701])

    @Test func offersAServerUntilRulesCoverAllItsPorts() throws {
        let m = try model()
        m.vpnServers = [office, VPNServer(name: "Office again", server: "203.0.113.7", ports: [500, 4500, 1701])]
        #expect(m.vpnServersWithoutRules.map(\.name) == ["Office"])

        m.addRules(for: office)

        #expect(m.vpnServersWithoutRules.isEmpty)
        #expect(m.rules.filter { $0.name == "Office" }.count == 3)
    }

    @Test func theFilterGetsTheVPNRouteFlag() throws {
        let m = try model()
        #expect(!m.engineConfiguration.routeViaVPN)
        m.routeViaVPN = true
        #expect(m.engineConfiguration.routeViaVPN)
    }

    @Test func addsOnlyWhatIsMissing() throws {
        let m = try model()
        let group = try #require(m.defaultGroup)
        let server = try #require(office.matcher)
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: server, port: .single(500), transport: .udp), groupID: group.id))
        m.vpnServers = [office]

        m.addRules(for: office)

        #expect(m.rules.filter { $0.condition.server == server }.count == 3)
    }
}
