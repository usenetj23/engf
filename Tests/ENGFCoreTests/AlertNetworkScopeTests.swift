import Foundation
import Testing
@testable import ENGFCore

@Suite struct AlertNetworkScopeTests {
    private func alert(ip: String) -> PendingAlert {
        PendingAlert(app: Fx.slack,
                     endpoint: Endpoint(host: nil, ip: ip, port: 5353, transport: .udp), direction: .incoming)
    }

    @Test func scopeKeepsItsStoredText() throws {
        let id = UUID()
        for scope in [AlertDecision.ServerScope.host, .domain, .any, .subnet, .localNetwork, .group(id)] {
            let data = try JSONEncoder().encode([scope])
            #expect(try JSONDecoder().decode([AlertDecision.ServerScope].self, from: data) == [scope])
        }
        #expect(AlertDecision.ServerScope(rawValue: "any") == .any)
        #expect(AlertDecision.ServerScope(rawValue: "group:nonsense") == nil)
    }

    @Test func privateAddressNamesItsSubnet() throws {
        let rule = try #require(AlertDecision(action: .allow, serverScope: .subnet).makeRule(for: alert(ip: "192.168.1.30"), groupID: UUID()))
        #expect(rule.condition.server == .cidr(try #require(CIDR("192.168.1.0/24"))))
    }

    @Test func publicAddressHasNoSubnet() {
        #expect(alert(ip: "8.8.8.8").endpoint.subnet == nil)
        #expect(alert(ip: "127.0.0.1").endpoint.subnet == nil)
    }

    @Test func localNetworkAndGroupScopesMakeTheirMatchers() throws {
        let id = UUID()
        let local = try #require(AlertDecision(action: .allow, serverScope: .localNetwork).makeRule(for: alert(ip: "10.0.0.5"), groupID: UUID()))
        #expect(local.condition.server == .network(.localNetwork))
        let group = try #require(AlertDecision(action: .allow, serverScope: .group(id)).makeRule(for: alert(ip: "10.0.0.5"), groupID: UUID()))
        #expect(group.condition.server == .group(id))
    }

    @Test func groupHoldsAnAddressOnlyThroughItsAddresses() throws {
        let home = HostGroup(name: "Home", entries: ["192.168.1.0/24", "example.com", "10.0.0.1-10.0.0.9"])
        #expect(home.containsAddress(try #require(IPAddress("192.168.1.30"))))
        #expect(home.containsAddress(try #require(IPAddress("10.0.0.5"))))
        #expect(!home.containsAddress(try #require(IPAddress("192.168.2.30"))))
    }
}
