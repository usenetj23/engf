import Foundation
import Testing
@testable import ENGFCore

@Suite("Routing through a VPN") struct RouteVPNTests {
    static let work = "6A1F3C2E-0B7D-4E59-9C1A-2B3D4E5F6071"
    static let home = "0F9E8D7C-6B5A-4938-8271-605F4E3D2C1B"

    static func services(work: String? = "utun4", home: String? = nil) -> VPNServices {
        VPNServices([VPNService(id: Self.work, name: "Work", interface: work), VPNService(id: Self.home, name: "Home", interface: home)])
    }

    func decision(_ serviceID: String? = Self.work, _ ifUnavailable: RouteUnavailable = .block) -> RouteDecision {
        RouteDecision(target: .vpn(serviceID: serviceID), ifUnavailable: ifUnavailable)
    }


    @Test func theTargetRoundTrips() throws {
        for target in [RouteTarget.vpn(serviceID: Self.work), .vpn(serviceID: nil)] {
            let data = try JSONEncoder().encode(target)
            #expect(try JSONDecoder().decode(RouteTarget.self, from: data) == target)
        }
        let any = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(RouteTarget.vpn(serviceID: nil))) as? [String: Any])
        #expect(Set(any.keys) == ["kind"] && any["kind"] as? String == "anyVPN")
        let named = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(RouteTarget.vpn(serviceID: Self.work))) as? [String: Any])
        #expect(named["kind"] as? String == "vpn" && named["service"] as? String == Self.work)
    }

    @Test func aRuleSavedBackByAnOlderBuildNeverWidensToAnyVPN() throws {
        for (target, expected) in [(RouteTarget.vpn(serviceID: Self.work), RouteTarget.unsupported(kind: "vpn")),
                                   (.vpn(serviceID: nil), .vpn(serviceID: nil))] {
            let older = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(target)) as? [String: Any])
            let kind = try #require(older["kind"] as? String)
            let savedBack = try JSONEncoder().encode(RouteTarget.unsupported(kind: kind))
            let read = try JSONDecoder().decode(RouteTarget.self, from: savedBack)
            #expect(read == expected)
            #expect(try JSONDecoder().decode(RouteTarget.self, from: JSONEncoder().encode(read)) == expected)
        }
        let unnamed = try JSONDecoder().decode(RouteTarget.self, from: Data(#"{"kind":"vpn"}"#.utf8))
        #expect(unnamed == .unsupported(kind: "vpn"))
        #expect(RouteDecision(target: unnamed, ifUnavailable: .block).plan(for: .tcp, availableInterfaces: ["en0", "utun4"],
                                                                          vpn: Self.services()) == .block)
    }

    @Test func aMalformedServiceIsUnsupported() throws {
        let broken = Data(#"{"kind":"vpn","service":42}"#.utf8)
        #expect(try JSONDecoder().decode(RouteTarget.self, from: broken) == .unsupported(kind: "vpn"))
        #expect(RouteTarget.vpn(serviceID: "../State:/x").problem != nil)
        #expect(RouteTarget.vpn(serviceID: "").problem != nil)
        #expect(RouteTarget.vpn(serviceID: Self.work).problem == nil)
    }

    @Test func anOlderBuildReadsItAsUnsupportedAndBlockStillBlocks() throws {
        let data = try JSONEncoder().encode(RouteTarget.vpn(serviceID: Self.work))
        let json = try #require(String(data: data, encoding: .utf8)).replacingOccurrences(of: "\"vpn\"", with: "\"vpnFromTheFuture\"")
        let read = try JSONDecoder().decode(RouteTarget.self, from: Data(json.utf8))
        #expect(read == .unsupported(kind: "vpnFromTheFuture"))
        let older = RouteDecision(target: read, ifUnavailable: .block)
        #expect(older.plan(for: .tcp, availableInterfaces: ["en0", "utun4"]) == .block)
        #expect(RouteDecision(target: read, ifUnavailable: .direct).plan(for: .tcp, availableInterfaces: ["en0"]) == .direct)
    }

    @Test func aRuleKeepsTheTargetThroughItsJSON() throws {
        var rule = Rule(name: "curl", action: .allow, condition: RuleCondition(), groupID: UUID())
        rule.routeVia = .vpn(serviceID: Self.work)
        rule.routeIfUnavailable = .block
        let back = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule))
        #expect(back.routeVia == .vpn(serviceID: Self.work) && back.routeIfUnavailable == .block)
    }


    @Test func aConnectedServiceCarriesItThroughItsTunnel() {
        let plan = decision().plan(for: .tcp, availableInterfaces: ["en0", "utun4"], vpn: Self.services())
        guard case .relay(let spec) = plan else { Issue.record("not relayed: \(plan)"); return }
        #expect(spec.target == .interface(name: "utun4") && !spec.fallsBackDirect)
        #expect(spec.requiredVPN == VPNTunnel(serviceID: Self.work, interface: "utun4"))
        #expect(spec.directRetry == nil)
    }

    @Test func udpAndQUICGoThroughTheTunnelToo() {
        for transport in [TransportProtocol.udp, .quic] {
            guard case .relay(let spec) = decision().plan(for: transport, availableInterfaces: ["utun4"], vpn: Self.services()) else {
                Issue.record("\(transport) not relayed"); continue
            }
            #expect(spec.target == .interface(name: "utun4"))
        }
    }

    @Test func aDisconnectedServiceIsUnavailable() {
        let down = Self.services(work: nil, home: "utun5")
        #expect(decision(Self.work, .block).plan(for: .tcp, availableInterfaces: ["en0", "utun5"], vpn: down) == .block)
        #expect(decision(Self.work, .direct).plan(for: .tcp, availableInterfaces: ["en0", "utun5"], vpn: down) == .direct)
        #expect(decision().plan(for: .tcp, availableInterfaces: ["en0"], vpn: Self.services()) == .block)
        #expect(decision().plan(for: .tcp, availableInterfaces: ["en0", "utun4"], vpn: nil) == .block)
        #expect(decision(UUID().uuidString).plan(for: .tcp, availableInterfaces: ["utun4"], vpn: Self.services()) == .block)
    }

    @Test func anyVPNTakesAConnectedService() {
        let plan = decision(nil).plan(for: .tcp, availableInterfaces: ["en0", "utun5"], vpn: Self.services(work: nil, home: "utun5"))
        guard case .relay(let spec) = plan else { Issue.record("not relayed: \(plan)"); return }
        #expect(spec.requiredVPN == VPNTunnel(serviceID: Self.home, interface: "utun5"))
        guard case .relay(let both) = decision(nil).plan(for: .tcp, availableInterfaces: ["utun4", "utun5"],
                                                         vpn: Self.services(work: "utun4", home: "utun5")) else { Issue.record("not relayed"); return }
        #expect(both.requiredVPN?.serviceID == Self.home)
        #expect(decision(nil).plan(for: .tcp, availableInterfaces: ["en0"], vpn: Self.services(work: nil)) == .block)
        #expect(decision(nil, .direct).plan(for: .udp, availableInterfaces: ["en0"], vpn: VPNServices()) == .direct)
    }

    @Test func blockClosesAndDirectDeclinesWithAClassKept() {
        var direct = decision(Self.work, .direct)
        direct.serviceClass = .background
        let down = Self.services(work: nil)
        guard case .relay(let spec) = direct.plan(for: .tcp, availableInterfaces: ["en0"], vpn: down) else { Issue.record("class lost"); return }
        #expect(spec.target == nil && spec.serviceClass == .background)
        #expect(direct.plan(for: .udp, availableInterfaces: ["en0"], vpn: down) == .direct)
        #expect(decision(Self.work, .block).plan(for: .udp, availableInterfaces: ["en0"], vpn: down) == .block)
    }

    @Test func aFullRelayBlocksAKillSwitch() {
        #expect(RoutingTable.plan(decision(), transport: .tcp, availableInterfaces: ["utun4"], relaysOpen: RoutingTable.maxRelays,
                                  vpn: Self.services()) == .block)
    }


    @Test func anInterfaceChangeAfterAReconnectEndsTheRelay() {
        guard case .relay(let spec) = decision().plan(for: .tcp, availableInterfaces: ["utun4"], vpn: Self.services()) else {
            Issue.record("not relayed"); return
        }
        #expect(spec.keepsVPN(Self.services()))
        #expect(!spec.keepsVPN(Self.services(work: "utun7")), "reconnected on another tunnel")
        #expect(!spec.keepsVPN(Self.services(work: nil)), "disconnected")
        #expect(!spec.keepsVPN(VPNServices()), "the service is gone")
        #expect(!spec.keepsVPN(nil), "not read")
        #expect(RelaySpec(target: .interface(name: "en0"), serviceClass: nil, fallsBackDirect: true).keepsVPN(nil))
    }


    @Test func theParserFindsVPNServicesAndTheirTunnels() {
        let keys = ["Setup:/Network/Service/\(Self.work)/Interface", "Setup:/Network/Service/\(Self.home)/Interface",
                    "Setup:/Network/Service/ETH/Interface", "Setup:/Network/Service/L2/Interface", "Setup:/Network/Service/PPPOE/Interface",
                    "Setup:/Network/Service/bad/id/Interface", "State:/Network/Service/X/Interface"]
        let values: [String: [String: Any]] = [
            "Setup:/Network/Service/\(Self.work)/Interface": ["Type": "VPN", "SubType": "com.wireguard.macos"],
            "Setup:/Network/Service/\(Self.work)": ["UserDefinedName": "Work"],
            "State:/Network/Service/\(Self.work)/IPv4": ["InterfaceName": "utun4"],
            "Setup:/Network/Service/\(Self.home)/Interface": ["Type": "IPSec"],
            "Setup:/Network/Service/\(Self.home)": ["UserDefinedName": "Home"],
            "State:/Network/Service/\(Self.home)/IPv6": ["InterfaceName": "ipsec0"],
            "Setup:/Network/Service/ETH/Interface": ["Type": "Ethernet"],
            "State:/Network/Service/ETH/IPv4": ["InterfaceName": "en0"],
            "Setup:/Network/Service/L2/Interface": ["Type": "PPP", "SubType": "L2TP"],
            "Setup:/Network/Service/PPPOE/Interface": ["Type": "PPP", "SubType": "PPPoE"],
            "State:/Network/Service/PPPOE/IPv4": ["InterfaceName": "ppp0"],
        ]
        let found = VPNState.connectedServices(keys: keys, values: values)
        #expect(found.services == [VPNService(id: Self.home, name: "Home", interface: "ipsec0"),
                                   VPNService(id: "L2", name: "VPN", interface: nil),
                                   VPNService(id: Self.work, name: "Work", interface: "utun4")])
        #expect(found.connected.map(\.id) == [Self.home, Self.work])
        #expect(found.interface(of: Self.work) == "utun4" && found.interface(of: "L2") == nil)
    }

    @Test func theParserIgnoresMalformedValues() {
        let key = "Setup:/Network/Service/\(Self.work)/Interface"
        let found = VPNState.connectedServices(keys: [key], values: [
            key: ["Type": "VPN"],
            "State:/Network/Service/\(Self.work)/IPv4": ["InterfaceName": "utun4; rm"],
            "State:/Network/Service/\(Self.work)/IPv6": ["InterfaceName": 7],
        ])
        #expect(found.services == [VPNService(id: Self.work, name: "VPN", interface: nil)])
        #expect(VPNState.connectedServices(keys: [key], values: [:]).services.isEmpty)
    }
}

@Suite("Routing through a VPN: rules") struct RouteVPNRuleTests {
    typealias F = Fx
    static let work = RouteVPNTests.work
    private let nodeRef = AppMatcher.app(AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path))

    func vpnRule(_ ifUnavailable: RouteUnavailable = .block, server: ServerMatcher = .any) -> Rule {
        var rule = F.rule(.allow, app: nodeRef, server: server)
        rule.routeVia = .vpn(serviceID: Self.work)
        rule.routeIfUnavailable = ifUnavailable
        return rule
    }

    func engine(_ rules: [Rule], flag: Bool = true) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], blocklists: [], mode: .alert)
        configuration.routingEnabled = true
        configuration.routeViaVPN = flag
        return RuleEngine(configuration)
    }

    func node(ip: String = "203.0.113.9", port: UInt16 = 443, transport: TransportProtocol = .tcp) -> ConnectionRequest {
        F.req(F.node, host: "api.example.com", ip: ip, port: port, transport: transport)
    }

    static let routing = VPNRouting(services: RouteVPNTests.services(), clients: [VPNServer(name: "Work", server: "198.51.100.7", ports: [51820])])

    @Test func theRuleRoutesThroughItsService() throws {
        let decision = try #require(RoutingTable.route(for: node(), in: engine([vpnRule()]), vpn: Self.routing))
        #expect(decision.target == .vpn(serviceID: Self.work) && decision.ifUnavailable == .block)
        guard case .relay(let spec) = RoutingTable.plan(decision, transport: .tcp, availableInterfaces: ["en0", "utun4"], relaysOpen: 0,
                                                        vpn: Self.routing.services) else { Issue.record("not relayed"); return }
        #expect(spec.target == .interface(name: "utun4"))
    }

    @Test func withoutTheFlagTheTargetIsNeverUsable() throws {
        let blocked = try #require(RoutingTable.route(for: node(), in: engine([vpnRule()], flag: false), vpn: Self.routing))
        #expect(blocked.target == .unsupported(kind: "vpn") && blocked.primaryTarget == .unsupported(kind: "vpn"))
        #expect(RoutingTable.plan(blocked, transport: .tcp, availableInterfaces: ["utun4"], relaysOpen: 0, vpn: Self.routing.services) == .block)
        let direct = try #require(RoutingTable.route(for: node(), in: engine([vpnRule(.direct)], flag: false), vpn: Self.routing))
        #expect(RoutingTable.plan(direct, transport: .tcp, availableInterfaces: ["utun4"], relaysOpen: 0, vpn: Self.routing.services) == .direct)
        #expect(RoutingTable.shouldEndUnrelayed(node(), in: engine([vpnRule()], flag: false)))
    }

    @Test func switchingTheFlagOffEndsRelays() throws {
        let decision = try #require(RoutingTable.route(for: node(), in: engine([vpnRule()]), vpn: Self.routing))
        #expect(!RoutingTable.shouldEnd(node(), relayedWith: decision, in: engine([vpnRule()]), vpn: Self.routing))
        #expect(RoutingTable.shouldEnd(node(), relayedWith: decision, in: engine([vpnRule()], flag: false), vpn: Self.routing))
    }

    @Test func theVPNClientsOwnTrafficIsNeverRouted() {
        let toServer = node(ip: "198.51.100.7", port: 51820, transport: .udp)
        #expect(RoutingTable.route(for: toServer, in: engine([vpnRule()]), vpn: Self.routing) == nil)
        #expect(!RoutingTable.shouldEndUnrelayed(toServer, in: engine([vpnRule()]), vpn: Self.routing))
        #expect(RoutingTable.route(for: node(ip: "198.51.100.7", port: 443), in: engine([vpnRule()]), vpn: Self.routing) != nil)
    }

    @Test func theVPNAppsAndSystemExtensionsAreNeverRouted() {
        let routing = VPNRouting(services: RouteVPNTests.services(), clients: [], providers: ["io.tailscale.ipn.macos"])
        let anyApp = engine([{ var rule = F.rule(.allow); rule.routeVia = .vpn(serviceID: nil); rule.routeIfUnavailable = .block; return rule }()])
        func request(_ app: AppIdentity) -> ConnectionRequest { F.req(app, host: nil, ip: "203.0.113.20", port: 41641, transport: .udp) }
        let provider = AppIdentity(name: "Tailscale", bundleID: "io.tailscale.ipn.macos.network-extension",
                                   path: "/Applications/Tailscale.app/Contents/PlugIns/IPNExtension.appex/Contents/MacOS/IPNExtension", signing: .adHoc)
        let systemExtension = AppIdentity(name: "Ext", bundleID: "com.example.vpn.ext",
                                          path: "/Library/SystemExtensions/0A1B/com.example.vpn.ext.systemextension/Contents/MacOS/com.example.vpn.ext",
                                          signing: .adHoc)
        let lookalike = AppIdentity(name: "Fake", bundleID: "io.tailscale.ipn.macosx", path: "/Applications/Fake.app/Contents/MacOS/Fake", signing: .adHoc)
        #expect(RoutingTable.route(for: request(provider), in: anyApp, vpn: routing) == nil)
        #expect(RoutingTable.route(for: request(systemExtension), in: anyApp, vpn: routing) == nil)
        #expect(RoutingTable.route(for: request(lookalike), in: anyApp, vpn: routing)?.target == .vpn(serviceID: nil))
        #expect(RoutingTable.route(for: request(F.node), in: anyApp, vpn: routing)?.target == .vpn(serviceID: nil))
        #expect(VPNServer.isProviderID("com.wireguard.macos") && !VPNServer.isProviderID("bad id") && !VPNServer.isProviderID("x"))
    }

    @Test func theEngineKnowsWhetherARuleRoutesThroughAVPN() {
        #expect(engine([vpnRule()]).hasVPNRouteRules)
        #expect(!engine([vpnRule()], flag: false).hasVPNRouteRules)
        var interface = vpnRule()
        interface.routeVia = .interface(name: "en0")
        #expect(!engine([interface]).hasVPNRouteRules)
        var disabled = vpnRule()
        disabled.isEnabled = false
        #expect(!engine([disabled]).hasVPNRouteRules)
    }

    @Test func aRuleAllowedWithoutVPNIsNeverRouted() {
        var exempt = F.rule(.allow, app: nodeRef, server: .host("api.example.com"))
        exempt.vpn = .exempt
        #expect(RoutingTable.route(for: node(), in: engine([vpnRule(), exempt]), vpn: Self.routing) == nil)
        var interface = vpnRule()
        interface.routeVia = .interface(name: "en0")
        #expect(RoutingTable.route(for: node(), in: engine([interface, exempt]), vpn: Self.routing)?.target == .interface(name: "en0"))
    }

    @Test func theConfigurationCarriesTheFlagAndAnOldOneHasItOff() throws {
        var sent = RuleEngine.Configuration()
        sent.routeViaVPN = true
        let back = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(sent))
        #expect(back.routeViaVPN)
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(sent)) as? [String: Any])
        json["routeViaVPN"] = nil
        let old = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(!old.routeViaVPN)
    }
}
