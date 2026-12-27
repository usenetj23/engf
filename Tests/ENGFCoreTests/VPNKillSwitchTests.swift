import Foundation
import Testing
@testable import ENGFCore

struct VPNKillSwitchTests {
    private let group = RuleGroup(name: "g")
    private let app = AppIdentity(name: "client", path: "/opt/client", signing: .adHoc)
    private let tunnel = NetworkInterface(name: "utun4", kind: .vpn)
    private var ref: AppRef { AppRef(name: "client", path: "/opt/client", identifyBy: .path) }

    private func rule(_ vpn: VPNPolicy?, action: RuleAction = .allow, server: ServerMatcher = .any) -> Rule {
        var rule = Rule(action: action, condition: RuleCondition(app: .app(ref), server: server), groupID: group.id)
        rule.vpn = vpn
        return rule
    }

    private func verdict(_ rules: [Rule], ip: String = "203.0.113.1", over interface: NetworkInterface = .ethernet,
                         wholeMac: Bool = false, onSubnet: Bool = false) -> Verdict {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [group], mode: .silentAllow)
        configuration.vpnKillSwitch = wholeMac
        return RuleEngine(configuration).evaluate(ConnectionRequest(app: app, host: nil, ip: ip, port: 443, interface: interface,
                                                                    onLocalSubnet: onSubnet))
    }

    @Test func onlyThroughVPNHoldsAgainstEveryOtherAllow() {
        let guarded = rule(.required)
        let narrow = rule(nil, server: .cidr(CIDR("203.0.113.1")!))
        #expect(verdict([guarded, narrow]).action == .deny)
        #expect(verdict([guarded, narrow]).matchedRuleID == guarded.id)
        #expect(verdict([guarded, narrow], over: tunnel).action == .allow)
        #expect(verdict([guarded], ip: "192.168.1.5", onSubnet: true).action == .allow)
        #expect(verdict([guarded], ip: "10.87.200.208").action == .deny)
        #expect(verdict([guarded], ip: "224.0.0.251").action == .allow)
        #expect(verdict([guarded], ip: "fe80::1").action == .allow)
        #expect(verdict([guarded], ip: "127.0.0.1", over: .loopback).action == .allow)
    }

    @Test func theMacWideSwitchLetsOnlyExemptRulesOut() {
        #expect(verdict([], wholeMac: true).action == .deny)
        #expect(verdict([], wholeMac: true).source == .vpnKillSwitch)
        #expect(verdict([rule(nil)], wholeMac: true).action == .deny)
        #expect(verdict([rule(.exempt)], wholeMac: true).action == .allow)
        #expect(verdict([rule(.exempt, action: .deny)], wholeMac: true).action == .deny)
        #expect(verdict([], over: tunnel, wholeMac: true).action == .allow)
        #expect(verdict([], ip: "192.168.1.5", wholeMac: true, onSubnet: true).action == .allow)
        #expect(verdict([], ip: "10.87.200.208", wholeMac: true).action == .deny)
        #expect(verdict([]).action == .allow)
    }


    private static let work = "6A1F3C2E-0B7D-4E59-9C1A-2B3D4E5F6071"
    private static func routing(connected: Bool = true) -> VPNRouting {
        VPNRouting(services: VPNServices([VPNService(id: work, name: "Work", interface: connected ? "utun4" : nil)]),
                   clients: [VPNServer(name: "Work", server: "198.51.100.7", ports: [51820])])
    }

    private func routedRule(_ ifUnavailable: RouteUnavailable = .block, vpn: VPNPolicy? = nil) -> Rule {
        var routed = rule(vpn)
        routed.routeVia = .vpn(serviceID: Self.work)
        routed.routeIfUnavailable = ifUnavailable
        return routed
    }

    private func engine(_ rules: [Rule], wholeMac: Bool = true, flag: Bool = true, pause: FilterPause? = nil) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [group], mode: .silentAllow, pause: pause)
        configuration.vpnKillSwitch = wholeMac
        configuration.routingEnabled = true
        configuration.routeViaVPN = flag
        return RuleEngine(configuration)
    }

    private func request(ip: String = "203.0.113.1", port: UInt16 = 443, transport: TransportProtocol = .tcp) -> ConnectionRequest {
        ConnectionRequest(app: app, host: nil, ip: ip, port: port, transport: transport, interface: .ethernet)
    }

    private func judged(_ engine: RuleEngine, _ r: ConnectionRequest, routing: VPNRouting? = routing(), proxyActive: Bool = true) -> Verdict {
        let admission = RoutingTable.throughVPN(r, in: engine, vpn: routing, proxyActive: proxyActive, now: Date())
        return engine.evaluate(admission?.request ?? r)
    }

    @Test func aDatagramRoutedThroughTheVPNIsNotDeniedForLeavingOutsideIt() {
        let e = engine([routedRule()])
        var udp = request()
        udp.transport = .udp
        #expect(RoutingTable.deniesDatagram(udp, in: e))
        #expect(!RoutingTable.deniesDatagram(udp, in: e, vpn: Self.routing()))
    }

    @Test func aKillSwitchRouteThroughAConnectedVPNCountsAsThroughTheVPN() throws {
        let e = engine([routedRule()])
        #expect(e.evaluate(request()).source == .vpnKillSwitch, "judged by its own interface it is denied")
        let admission = try #require(RoutingTable.throughVPN(request(), in: e, vpn: Self.routing(), proxyActive: true))
        #expect(admission.request.interface == tunnel && admission.tunnel == VPNTunnel(serviceID: Self.work, interface: "utun4"))
        #expect(judged(e, request()).action == .allow)
        let decision = try #require(RoutingTable.route(for: request(), in: e, vpn: Self.routing()))
        #expect(decision.target == .vpn(serviceID: Self.work) && decision.ifUnavailable == .block)
        guard case .relay(let spec) = decision.plan(for: .tcp, availableInterfaces: ["en5", "utun4"], vpn: Self.routing().services) else {
            Issue.record("not relayed"); return
        }
        #expect(spec.target == .interface(name: "utun4") && spec.directRetry == nil)
    }

    @Test func onlyThroughVPNAcceptsAKillSwitchRouteThroughTheVPN() {
        let e = engine([routedRule(vpn: .required)], wholeMac: false)
        #expect(e.evaluate(request()).action == .deny)
        #expect(judged(e, request()).action == .allow)
        #expect(judged(e, request(), routing: Self.routing(connected: false)).action == .deny)
    }

    @Test func everyOtherCaseIsUnchangedAndFailsClosed() {
        let e = engine([routedRule()])
        #expect(judged(e, request(), proxyActive: false).source == .vpnKillSwitch, "the proxy is not running")
        #expect(judged(e, request(), routing: nil).source == .vpnKillSwitch, "the services were not read")
        #expect(judged(e, request(), routing: Self.routing(connected: false)).source == .vpnKillSwitch, "the service is disconnected")
        #expect(judged(engine([routedRule(.direct)]), request()).source == .vpnKillSwitch, "Connect directly could leave directly")
        #expect(judged(engine([routedRule()], flag: false), request()).source == .vpnKillSwitch, "VPN routes are not allowed")
        #expect(judged(e, request(port: 53, transport: .udp)).source == .vpnKillSwitch, "port 53 never reaches the proxy")
        #expect(judged(e, request(transport: .icmp)).source == .vpnKillSwitch, "ICMP never reaches the proxy")
        #expect(judged(e, request(ip: "198.51.100.7", port: 51820, transport: .udp)).source == .vpnKillSwitch, "the VPN's own server")
        var other = rule(nil, server: .cidr(CIDR("203.0.113.1")!))
        other.routeVia = .interface(name: "en5")
        other.routeIfUnavailable = .block
        #expect(judged(engine([routedRule(), other]), request()).source == .vpnKillSwitch)
    }

    @Test func aPauseOrNoRoutingLeavesItAsBefore() {
        let paused = engine([routedRule()], pause: FilterPause(until: nil))
        #expect(RoutingTable.throughVPN(request(), in: paused, vpn: Self.routing(), proxyActive: true) == nil)
        var off = engine([routedRule()]).configuration
        off.routingEnabled = false
        #expect(RoutingTable.throughVPN(request(), in: RuleEngine(off), vpn: Self.routing(), proxyActive: true) == nil)
    }

    @Test func aDisconnectOrAReconnectOnAnotherTunnelEndsTheRelay() throws {
        let e = engine([routedRule()])
        let decision = try #require(RoutingTable.route(for: request(), in: e, vpn: Self.routing()))
        #expect(!RoutingTable.shouldEnd(request(), relayedWith: decision, in: e, vpn: Self.routing()))
        #expect(RoutingTable.shouldEnd(request(), relayedWith: decision, in: e, vpn: Self.routing(connected: false)))
        guard case .relay(let spec) = decision.plan(for: .tcp, availableInterfaces: ["en5", "utun4"], vpn: Self.routing().services) else {
            Issue.record("not relayed"); return
        }
        let moved = VPNServices([VPNService(id: Self.work, name: "Work", interface: "utun7")])
        #expect(spec.keepsVPN(Self.routing().services) && !spec.keepsVPN(moved))
        #expect(!RoutingTable.shouldEnd(request(), relayedWith: decision, in: e, vpn: VPNRouting(services: moved, clients: [])))
    }

    @Test func onlyTCPAndUDPSocketsCountAsThroughTheVPN() {
        let e = engine([routedRule()])
        let udp = request(transport: .udp)
        #expect(RoutingTable.throughVPN(request(), socketProtocol: IPPROTO_TCP, in: e, vpn: Self.routing(), proxyActive: true) != nil)
        #expect(RoutingTable.throughVPN(udp, socketProtocol: IPPROTO_UDP, in: e, vpn: Self.routing(), proxyActive: true) != nil)
        for other in [IPPROTO_RAW, Int32(47), IPPROTO_ICMP, Int32(50)] {
            #expect(RoutingTable.throughVPN(udp, socketProtocol: other, in: e, vpn: Self.routing(), proxyActive: true) == nil, "protocol \(other)")
        }
        #expect(RoutingTable.throughVPN(request(), socketProtocol: IPPROTO_UDP, in: e, vpn: Self.routing(), proxyActive: true) == nil,
                "a socket that does not match its transport")
    }

    @Test func withoutTheProxyTheFilterHoldsAKillSwitchRoute() {
        var interface = rule(nil)
        interface.routeVia = .interface(name: "en5")
        interface.routeIfUnavailable = .block
        let pinned = engine([interface], wholeMac: false)
        #expect(RoutingTable.unguardedKillSwitch(request(), socketProtocol: IPPROTO_TCP, in: pinned)?.routeRuleID == interface.id)
        #expect(RoutingTable.unguardedKillSwitch(request(transport: .udp), socketProtocol: IPPROTO_UDP, in: pinned) != nil)
        #expect(RoutingTable.unguardedKillSwitch(request(port: 53, transport: .udp), in: pinned) == nil, "port 53 goes to the DNS proxy")
        #expect(RoutingTable.unguardedKillSwitch(request(transport: .icmp), in: pinned) == nil, "ICMP never reaches the proxy")
        #expect(RoutingTable.unguardedKillSwitch(request(transport: .udp), socketProtocol: Int32(47), in: pinned) == nil)
        #expect(RoutingTable.unguardedKillSwitch(request(ip: "127.0.0.1"), in: pinned) == nil, "loopback stays on the Mac")
        interface.routeIfUnavailable = .direct
        #expect(RoutingTable.unguardedKillSwitch(request(), in: engine([interface], wholeMac: false)) == nil)
        #expect(RoutingTable.unguardedKillSwitch(request(), in: engine([routedRule()], wholeMac: false)) != nil)
        #expect(RoutingTable.unguardedKillSwitch(request(), in: engine([routedRule()], wholeMac: false, flag: false)) != nil)
        var off = engine([routedRule()], wholeMac: false).configuration
        off.routingEnabled = false
        #expect(RoutingTable.unguardedKillSwitch(request(), in: RuleEngine(off)) == nil, "routing off: no kill switch")
    }

    @Test func theNewChoicesSurviveSavingAndOldDataHasNone() throws {
        var saved = rule(.required)
        saved.coversHelpers = true
        let back = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(saved))
        #expect(back.vpn == .required && back.coversHelpers == true)
        var configuration = RuleEngine.Configuration()
        configuration.vpnKillSwitch = true
        configuration.helpersAnyProgram = true
        let read = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(configuration))
        #expect(read.vpnKillSwitch && read.helpersAnyProgram)
        let old = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule(nil)))
        #expect(old.vpn == nil && old.coversHelpers == nil)
    }

    @Test func tidyingNeverCallsAGuardRedundant() {
        #expect(!RuleAnalyzer.includes(rule(nil), rule(.required)))
        var helpers = rule(nil)
        helpers.coversHelpers = true
        #expect(!RuleAnalyzer.includes(rule(nil), helpers))
    }
}
