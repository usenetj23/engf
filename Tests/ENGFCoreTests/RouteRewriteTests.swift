import Foundation
import Network
import Testing
@testable import ENGFCore

@Suite("Route to another server") struct RouteRewriteTests {
    typealias F = Fx
    private let nodeRef = AppMatcher.app(AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path))
    private let target = RouteTarget.endpoint(host: "10.0.0.2", port: 8443)

    private func rewriting(_ rule: Rule, to target: RouteTarget? = nil, ifUnavailable: RouteUnavailable? = nil) -> Rule {
        var rule = rule
        rule.routeVia = target ?? self.target
        rule.routeIfUnavailable = ifUnavailable
        return rule
    }

    private func engine(_ rules: [Rule], mode: OperatingMode = .alert, blocklists: [Blocklist] = [],
                        change: (inout RuleEngine.Configuration) -> Void = { _ in }) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], blocklists: blocklists, mode: mode)
        configuration.routingEnabled = true
        change(&configuration)
        return RuleEngine(configuration)
    }

    private func narrow(_ block: RouteUnavailable? = nil) -> Rule {
        rewriting(F.rule(.allow, app: nodeRef, server: .host("api.example.com")), ifUnavailable: block)
    }

    private func server(host: String? = nil, ip: String? = "10.0.0.2", port: UInt16 = 8443, transport: TransportProtocol = .tcp,
                        interface: NetworkInterface = .wifi) -> ConnectionRequest {
        ConnectionRequest(app: F.node, host: host, ip: ip, port: port, transport: transport, interface: interface)
    }

    private func decoded(_ json: String) throws -> RouteTarget { try JSONDecoder().decode(RouteTarget.self, from: Data(json.utf8)) }

    @Test func itIsSavedAndReadBack() throws {
        for target in [target, .endpoint(host: "dev.example", port: nil), .endpoint(host: "fd00::2", port: 443)] {
            #expect(try JSONDecoder().decode(RouteTarget.self, from: JSONEncoder().encode(target)) == target)
        }
        #expect(try decoded(#"{"kind":"endpoint","host":"10.0.0.2","port":null}"#) == .endpoint(host: "10.0.0.2", port: nil))
    }

    @Test func aDamagedOneIsNeverUsable() throws {
        for json in [#"{"kind":"endpoint"}"#, #"{"kind":"endpoint","port":80}"#, #"{"kind":"endpoint","host":"10.0.0.2","port":70000}"#,
                     #"{"kind":"endpoint","host":"10.0.0.2","port":"80"}"#] {
            let read = try decoded(json)
            #expect(read == .unsupported(kind: "endpoint"), "\(json)")
            #expect(RouteDecision(target: read, ifUnavailable: .block).plan(for: .tcp, availableInterfaces: ["en0"], rewriteAdmitted: true) == .block)
        }
    }

    @Test func onlyOneServerAndNotPort53() {
        for good in [target, .endpoint(host: "dev.example", port: nil), .endpoint(host: "127.0.0.1", port: 8080), .endpoint(host: "::1", port: nil)] {
            #expect(good.problem == nil, "\(good)")
        }
        for bad in [RouteTarget.endpoint(host: "", port: nil), .endpoint(host: "not a host", port: 80), .endpoint(host: "10.0.0.2", port: 0),
                    .endpoint(host: "10.0.0.2", port: 53), .endpoint(host: "224.0.0.251", port: 5353), .endpoint(host: "255.255.255.255", port: 9),
                    .endpoint(host: "0.0.0.0", port: 80), .endpoint(host: "0:0:0:0:0:0:0:0", port: 80)] {
            #expect(bad.problem != nil, "\(bad)")
            #expect(!RuleValidator.validate(rewriting(F.rule(.allow, app: nodeRef), to: bad)).isEmpty, "an imported rule is refused")
        }
    }

    @Test func thePortIsKeptUnlessNamed() throws {
        let named = try #require(target.rewritten(port: 443)), kept = try #require(RouteTarget.endpoint(host: "dev.example", port: nil).rewritten(port: 443))
        #expect(named == ("10.0.0.2", 8443) && kept == ("dev.example", 443))
        #expect(RouteTarget.interface(name: "en0").rewritten(port: 443) == nil)
    }

    @Test func theTitleNamesTheServer() {
        #expect(rewriting(F.rule(.allow, app: nodeRef)).title().hasSuffix("via server 10.0.0.2:8443"))
        #expect(RouteTarget.endpoint(host: "fd00::2", port: 443).phrase == "server [fd00::2]:443")
        #expect(RouteTarget.endpoint(host: "dev.example", port: nil).phrase == "server dev.example")
    }

    @Test func withoutAJudgementTheRouteIsUnavailable() {
        for transport in [TransportProtocol.tcp, .udp, .quic] {
            #expect(RouteDecision(target: target).plan(for: transport, availableInterfaces: []) == .direct)
            #expect(RouteDecision(target: target, ifUnavailable: .block).plan(for: transport, availableInterfaces: []) == .block)
            #expect(RouteDecision(target: target, ifUnavailable: .block).plan(for: transport, availableInterfaces: [], rewriteAdmitted: true)
                == .relay(RelaySpec(target: target, serviceClass: nil, fallsBackDirect: false)))
        }
    }

    @Test func theRuleThatNamesTheServerAnswersForTheModeOnly() {
        for mode in [OperatingMode.alert, .silentDeny, .silentAllow] {
            #expect(RoutingTable.admitsRewrite(server(), to: target, in: engine([narrow()], mode: mode)), "\(mode)")
        }
    }

    @Test func whatDecidesAboutTheOtherServerHolds() {
        let deny = F.rule(.deny, server: .cidr(CIDR("10.0.0.0/8")!)), ask = F.rule(.ask, app: nodeRef, server: .cidr(CIDR("10.0.0.2/32")!))
        #expect(!RoutingTable.admitsRewrite(server(), to: target, in: engine([narrow(), deny])))
        #expect(!RoutingTable.admitsRewrite(server(), to: target, in: engine([narrow(), ask])), "the proxy cannot ask")
        #expect(!RoutingTable.admitsRewrite(server(), to: target, in: engine([narrow()], blocklists: [F.blocklist(["10.0.0.2"])])))
        #expect(!RoutingTable.admitsRewrite(server(ip: "203.0.113.50"), to: .endpoint(host: "203.0.113.50", port: 8443),
                                            in: engine([narrow()]) { $0.lockdown = true }))
        #expect(!RoutingTable.admitsRewrite(server(ip: "203.0.113.50"), to: .endpoint(host: "203.0.113.50", port: 8443),
                                            in: engine([narrow()]) { $0.vpnKillSwitch = true }))
    }

    @Test func aNameIsJudgedByNameAndByTheAddressItResolvedTo() {
        let target = RouteTarget.endpoint(host: "dev.example", port: nil)
        let rule = rewriting(narrow(), to: target)
        let byName = engine([rule], blocklists: [F.blocklist(["dev.example"])]), byAddress = engine([rule], blocklists: [F.blocklist(["10.0.0.2"])])
        #expect(!RoutingTable.admitsRewrite(server(host: "dev.example", ip: nil, port: 443), to: target, in: byName))
        #expect(RoutingTable.admitsRewrite(server(host: "dev.example", ip: nil, port: 443), to: target, in: byAddress))
        #expect(!RoutingTable.admitsRewrite(server(host: "dev.example", port: 443), to: target, in: byAddress))
        #expect(!RoutingTable.admitsRewrite(server(port: 443), alternativeHost: "dev.example", to: target, in: byName), "the other name counts too")
    }

    @Test func itNeverLeadsAroundAnotherKillSwitch() {
        let elsewhere = rewriting(F.rule(.allow, app: nodeRef, server: .cidr(CIDR("10.0.0.0/8")!)), to: .interface(name: "en7"), ifUnavailable: .block)
        #expect(!RoutingTable.admitsRewrite(server(), to: target, in: engine([narrow(), elsewhere])))
        #expect(RoutingTable.admitsRewrite(server(), to: target, in: engine([rewriting(F.rule(.allow, app: nodeRef), ifUnavailable: .block)])))
    }

    @Test func port53AndOtherTargetsAreRefused() {
        let same = RouteTarget.endpoint(host: "10.0.0.2", port: nil)
        #expect(!RoutingTable.admitsRewrite(server(port: 53), to: same, in: engine([narrow()])))
        #expect(!RoutingTable.admitsRewrite(server(), to: .interface(name: "en0"), in: engine([narrow()])))
    }

    @Test func aServerOnThisMacIsJudgedLikeAnyOther() {
        let local = RouteTarget.endpoint(host: "127.0.0.1", port: 8080)
        let loopback = server(ip: "127.0.0.1", port: 8080, interface: NetworkInterface(name: "lo0", kind: .loopback))
        #expect(RoutingTable.admitsRewrite(loopback, to: local, in: engine([rewriting(narrow(), to: local)])))
        let deny = F.rule(.deny, app: nodeRef, server: .cidr(CIDR("127.0.0.0/8")!))
        #expect(!RoutingTable.admitsRewrite(loopback, to: local, in: engine([rewriting(narrow(), to: local), deny])))
    }

    @Test func onlyDatagramsWithTheSameRouteAreRewritten() {
        let e = engine([narrow()])
        let routed = RoutingTable.route(for: F.req(F.node, host: "api.example.com", ip: "203.0.113.9", transport: .udp), in: e)
        let other = RoutingTable.route(for: F.req(F.node, host: "other.example", ip: "203.0.113.77", transport: .udp), in: engine([narrow(), F.rule(.allow, app: nodeRef)]))
        #expect(RoutingTable.rewritesDatagram(to: routed, relayTarget: target))
        #expect(!RoutingTable.rewritesDatagram(to: other, relayTarget: target))
        #expect(!RoutingTable.rewritesDatagram(to: RouteDecision(target: .endpoint(host: "10.0.0.2", port: nil)), relayTarget: target))
        #expect(!RoutingTable.rewritesDatagram(to: RouteDecision(target: .interface(name: "en0")), relayTarget: .interface(name: "en0")))
        #expect(!RoutingTable.rewritesDatagram(to: routed, relayTarget: nil), "after falling back nothing is rewritten")
    }

    @Test func aKillSwitchToAServerIsGuardedAndGuardedAgainstLikeAnyRoute() {
        let block = narrow(.block)
        #expect(block.riskyKind == .routeKillSwitch)
        #expect(RoutingTable.unguardedKillSwitch(F.req(F.node, host: "api.example.com", ip: "203.0.113.9"), in: engine([block]))?.target == target)
        #expect(RoutingTable.shouldEndUnrelayed(F.req(F.node, host: "api.example.com", ip: "203.0.113.9"), in: engine([block])))
        var changed = block
        changed.routeVia = .endpoint(host: "10.0.0.3", port: 8443)
        #expect(!RuleTightening.onlyTightens(block, to: changed), "another server waits for the settings lock")
        var added = block
        added.routeVia = nil; added.routeIfUnavailable = nil
        #expect(!RuleTightening.onlyTightens(added, to: block))
    }

    @Test func aRefusingServerFailsAtOnceAndNoInterfaceIsPinned() throws {
        #expect(RouteFailure.isDefiniteRefusal(target: target, posixCode: ECONNREFUSED))
        #expect(!RouteFailure.isDefiniteRefusal(target: target, posixCode: ETIMEDOUT))
        let made = try RelayParameters.make(RelaySpec(target: target, serviceClass: nil, fallsBackDirect: true), transport: .udp, interface: nil).get()
        #expect(made.requiredInterface == nil)
    }

    @Test func aNumberTheSystemReadsAsAnAddressIsNoHostName() {
        for odd in ["10.1", "127.1", "167772162", "0x0a000002", "0", "224.1", "4294967296", "0x7f.1", "99", "10.1.", " 10.1"] {
            #expect(RouteTarget.endpoint(host: odd, port: 80).problem != nil, "\(odd)")
            #expect(!RoutingTable.admitsRewrite(server(port: 80), to: .endpoint(host: odd, port: 80), in: engine([narrow()])), "\(odd)")
        }
        for name in ["dev.example", "10.example", "1e3.example", "0x.example", "server-1"] {
            #expect(RouteTarget.endpoint(host: name, port: 80).problem == nil, "\(name)")
        }
    }

    @Test func hostNamesAndAddressesMeanTheSameToTheSystem() {
        for host in ["010.0.0.2", "10.0.0.02", "10.1", "0", "0x0a000002", "10.0.0.2", "::1", "::ffff:10.0.0.2", "dev.example", "10.0.0.2.", "1.2.3.4.5"] {
            guard RouteTarget.endpoint(host: host, port: 80).problem == nil else { continue }
            let isName = if case .name = NWEndpoint.Host(host) { true } else { false }
            #expect(isName == (IPAddress(host) == nil), "\(host)")
        }
    }

    @Test func aServerGivenByAddressIsJudgedBeforeItAnswers() {
        #expect(target.judgedAddress(reached: nil) == "10.0.0.2")
        #expect(target.judgedAddress(reached: "10.9.9.9") == "10.0.0.2")
        let name = RouteTarget.endpoint(host: "dev.example", port: nil)
        #expect(name.judgedAddress(reached: nil) == nil && name.judgedAddress(reached: "10.0.0.2") == "10.0.0.2")
        #expect(RouteTarget.interface(name: "en0").judgedAddress(reached: "10.0.0.2") == nil)
    }

    @Test func aRuleChangeDecidesEachDestinationAnew() {
        func keeps(_ path: RoutingTable.DatagramPath, _ decision: RouteDecision?) -> Bool {
            RoutingTable.keepsDatagramPath(path, decision: decision, relayTarget: target)
        }
        let same = RouteDecision(target: target), blocking = RouteDecision(target: target, ifUnavailable: .block)
        let other = RouteDecision(target: .endpoint(host: "10.0.0.3", port: 8443)), guarded = RouteDecision(target: .interface(name: "en7"), ifUnavailable: .block)
        #expect(keeps(.otherServer, same) && keeps(.otherServer, blocking))
        #expect(!keeps(.otherServer, nil) && !keeps(.otherServer, other) && !keeps(.otherServer, guarded))
        #expect(keeps(.itself, nil) && keeps(.itself, other))
        #expect(!keeps(.itself, same) && !keeps(.itself, guarded))
        #expect(keeps(.fallback, same) && keeps(.fallback, nil), "an open exchange is not cut by an unrelated change")
        #expect(!keeps(.fallback, blocking) && !keeps(.fallback, guarded))
    }

    @Test func removingTheRuleOfOneDestinationEndsItsRewrite() {
        let toB = ConnectionRequest(app: F.node, host: "b.example", ip: "203.0.113.77", port: 443, transport: .quic)
        let second = rewriting(F.rule(.allow, app: nodeRef, server: .host("b.example")))
        func route(_ rules: [Rule]) -> RouteDecision? { RoutingTable.route(for: toB, alternativeHost: nil, in: engine(rules), isOpen: true).decision }
        #expect(RoutingTable.keepsDatagramPath(.otherServer, decision: route([narrow(), second]), relayTarget: target))
        #expect(!RoutingTable.keepsDatagramPath(.otherServer, decision: route([narrow()]), relayTarget: target))
    }

    @Test func aDeniedDestinationGetsNoDatagramByEitherName() {
        let toB = ConnectionRequest(app: F.node, host: nil, ip: "203.0.113.77", port: 443, transport: .quic)
        let e = engine([F.rule(.allow, app: nodeRef), F.rule(.deny, app: nodeRef, server: .host("b.example"))])
        #expect(!RoutingTable.deniesDatagram(toB, in: e))
        #expect(RoutingTable.deniesDatagram(toB, alternativeHost: "b.example", in: e))
        #expect(!RoutingTable.deniesDatagram(toB, in: engine([])), "Ask counts as let through, as for the flow itself")
        #expect(RoutingTable.deniesDatagram(toB, in: engine([], mode: .silentDeny)))
    }

    @Test func whatIsRememberedAboutADestinationRunsOut() {
        var memory = DatagramMemory<String>(capacity: 2, lifetime: 60)
        func note(_ outcome: DatagramMemory<String>.Outcome, for name: String, at now: Date) -> Bool { memory.note(outcome, for: name, at: now) }
        #expect(note(.refused, for: "a", at: F.t0))
        #expect(note(.fallback, for: "b", at: F.t0.addingTimeInterval(30)))
        #expect(memory.outcome(for: "a", at: F.t0.addingTimeInterval(59)) == .refused)
        #expect(memory.outcome(for: "a", at: F.t0.addingTimeInterval(60)) == nil)
        #expect(memory.outcome(for: "a", at: F.t0.addingTimeInterval(-1)) == nil, "the clock was set back")
        #expect(!note(.fallback, for: "c", at: F.t0.addingTimeInterval(59)), "full")
        #expect(memory.outcome(for: "c", at: F.t0.addingTimeInterval(59)) == nil && memory.count == 2)
        #expect(note(.refused, for: "b", at: F.t0.addingTimeInterval(59)), "one that is there can change")
        #expect(note(.fallback, for: "c", at: F.t0.addingTimeInterval(61)), "what ran out makes room")
        #expect(memory.count == 2)
        memory.forgetAll()
        #expect(memory.count == 0 && memory.outcome(for: "c", at: F.t0.addingTimeInterval(61)) == nil)
    }
}
