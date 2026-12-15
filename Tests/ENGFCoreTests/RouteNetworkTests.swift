import Foundation
import Testing
@testable import ENGFCore

@Suite("Routing to a known network") struct RouteNetworkTests {
    static let hotspot = NetworkSignature(subnet: CIDR("172.20.10.0/28")!, gatewayMAC: "2a:49:e9:92:88:64")!
    static let home = NetworkSignature(subnet: CIDR("192.168.1.0/24")!, gatewayMAC: "18:fd:74:cf:84:2e")!
    static let profile = UUID()

    func decision(_ ifUnavailable: RouteUnavailable = .block) -> RouteDecision {
        RouteDecision(target: .profileNetwork(profileID: Self.profile), ifUnavailable: ifUnavailable)
    }

    func networks(_ current: [String: NetworkSignature]) -> RouteNetworks {
        RouteNetworks(current: current, bound: [Self.profile: [Self.hotspot]])
    }

    @Test func theInterfaceOnTheProfilesNetworkCarriesIt() {
        let plan = decision().plan(for: .tcp, availableInterfaces: ["en0", "en14"], networks: networks(["en0": Self.hotspot, "en14": Self.home]))
        guard case .relay(let spec) = plan else { Issue.record("not relayed: \(plan)"); return }
        #expect(spec.target == .interface(name: "en0") && spec.requiredNetworks == [Self.hotspot] && !spec.fallsBackDirect)
    }

    @Test func aPhoneByUSBIsTheSameNetworkOnAnotherInterface() {
        let plan = decision().plan(for: .quic, availableInterfaces: ["en7", "en14"], networks: networks(["en7": Self.hotspot, "en14": Self.home]))
        guard case .relay(let spec) = plan else { Issue.record("not relayed: \(plan)"); return }
        #expect(spec.target == .interface(name: "en7"))
    }

    @Test func theInterfaceOnAnotherNetworkDoesNotCarryIt() {
        let current = networks(["en0": Self.home, "en14": Self.home])
        #expect(decision(.block).plan(for: .tcp, availableInterfaces: ["en0", "en14"], networks: current) == .block)
        #expect(decision(.direct).plan(for: .udp, availableInterfaces: ["en0", "en14"], networks: current) == .direct)
    }

    @Test func anUnresolvedRouterOrNoReadingIsUnavailable() {
        #expect(decision().plan(for: .tcp, availableInterfaces: ["en0"], networks: networks([:])) == .block)
        #expect(decision().plan(for: .tcp, availableInterfaces: ["en0"], networks: nil) == .block)
        #expect(decision().plan(for: .tcp, availableInterfaces: [], networks: networks(["en0": Self.hotspot])) == .block)
    }

    @Test func aProfileWithoutBoundNetworksIsUnavailable() {
        let none = RouteNetworks(current: ["en0": Self.hotspot], bound: [:])
        #expect(decision().plan(for: .tcp, availableInterfaces: ["en0"], networks: none) == .block)
    }

    @Test func aRelayKeepsItsRouteOnlyWhileItsInterfaceStaysOnTheNetwork() {
        let spec = RelaySpec(target: .interface(name: "en0"), serviceClass: nil, fallsBackDirect: false, requiredNetworks: [Self.hotspot])
        #expect(spec.keepsNetwork(["en0": Self.hotspot]))
        #expect(!spec.keepsNetwork(["en0": Self.home]))
        #expect(!spec.keepsNetwork([:]))
        #expect(spec.directRetry == nil)
        let plain = RelaySpec(target: .interface(name: "en0"), serviceClass: nil, fallsBackDirect: true)
        #expect(plain.keepsNetwork([:]))
    }

    @Test func theTargetRoundTripsAndAnOlderBuildReadsItAsUnsupported() throws {
        let target = RouteTarget.profileNetwork(profileID: Self.profile)
        let data = try JSONEncoder().encode(target)
        #expect(try JSONDecoder().decode(RouteTarget.self, from: data) == target)
        let keys = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any]).keys
        #expect(Set(keys) == ["kind", "profile"])
        let broken = Data(#"{"kind":"profileNetwork"}"#.utf8)
        #expect(try JSONDecoder().decode(RouteTarget.self, from: broken) == .unsupported(kind: "profileNetwork"))
    }

    @Test func eachInterfaceGetsTheNetworkOfItsOwnRouter() {
        let routers = [NetworkSignatures.Router(interface: "en0", address: "172.20.10.1", mac: "2a:49:e9:92:88:64"),
                       NetworkSignatures.Router(interface: "en14", address: "192.168.1.254", mac: "18:fd:74:cf:84:2e"),
                       NetworkSignatures.Router(interface: "en5", address: "10.0.0.1", mac: nil)]
        let found = NetworkSignatures.byInterface(subnets: [("en0", CIDR("172.20.10.0/28")!), ("en14", CIDR("192.168.1.0/24")!),
                                                            ("en5", CIDR("10.0.0.0/24")!)], routers: routers)
        #expect(found == ["en0": Self.hotspot, "en14": Self.home])
    }

    @Test func theConfigurationCarriesTheNetworksAndAnOldOneHasNone() throws {
        var configuration = RuleEngine.Configuration()
        configuration.routeNetworks = [Self.profile: [Self.hotspot]]
        let data = try JSONEncoder().encode(configuration)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: data).routeNetworks == configuration.routeNetworks)
    }
}
