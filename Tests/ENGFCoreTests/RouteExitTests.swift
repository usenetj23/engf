import Foundation
import Testing
@testable import ENGFCore

@Suite("The way a routed connection leaves") struct RouteExitTests {
    typealias F = Fx
    private static let slack = AppMatcher.app(AppRef(name: "Slack", bundleID: F.slack.bundleID, teamID: "BQR82RBBHL"))
    private static let tunnel = NetworkInterface(name: "utun4", kind: .vpn), wifi = NetworkInterface(name: "en0", kind: .wifi)
    private static let ways = [RouteExit(interface: wifi), RouteExit(interface: tunnel)]
    private static let request = ConnectionRequest(app: F.slack, host: "a.example", ip: "93.184.216.34", port: 443, transport: .tcp, interface: tunnel)

    private func routed(_ rule: Rule, block: RouteUnavailable = .direct) -> Rule {
        var rule = rule
        (rule.routeVia, rule.routeIfUnavailable) = (.interface(name: "en0"), block)
        return rule
    }

    private func configuration(_ rules: [Rule], _ change: (inout FilterConfiguration) -> Void = { _ in }) -> FilterConfiguration {
        var c = FilterConfiguration(rules: rules, groups: [F.group], mode: .silentAllow)
        c.routingEnabled = true
        change(&c)
        return c
    }

    private func names(_ c: FilterConfiguration, _ ways: [RouteExit] = ways) -> Set<String> {
        Set(RoutingTable.admittedExits(Self.request, among: ways, in: RuleEngine(c), now: F.t0).map(\.interface.name))
    }

    @Test func noRouteLeadsOutOfTheVPN() {
        let wide = routed(F.rule(.allow))
        var slack = F.rule(.allow, app: Self.slack)
        #expect(names(configuration([wide, slack])) == ["en0", "utun4"])
        slack.vpn = .required
        let engine = RuleEngine(configuration([wide, slack]))
        #expect(engine.evaluate(Self.request, now: F.t0).action == .allow)
        #expect(RoutingTable.route(for: Self.request, in: engine, now: F.t0)?.target == .interface(name: "en0"))
        #expect(names(configuration([wide, slack])) == ["utun4"])
        #expect(names(configuration([wide]) { $0.vpnKillSwitch = true }) == ["utun4"])
        var both = wide
        both.vpn = .required
        #expect(names(configuration([both]) { $0.mode = .silentDeny }) == ["utun4"])
    }

    @Test func theExitCountryIsTheOneOfTheInterfaceUsed() {
        var swiss = F.rule(.allow, app: Self.slack)
        swiss.exitCountry = ExitCountryRule(countries: ["CH"])
        let c = configuration([routed(F.rule(.allow)), swiss]) { $0.exitCountries = ["en0": "PL", "utun4": "CH", "utun7": "DE"] }
        #expect(names(c, Self.ways + [RouteExit(interface: NetworkInterface(name: "utun7", kind: .vpn))]) == ["utun4"])
        #expect(names(c, [RouteExit(interface: Self.tunnel, by: .proxy)]).isEmpty)
    }

    @Test func aWayThatIsRefusedCountsAsNotThere() {
        let up: Set = ["en0", "utun4", "utun5"]
        func plan(_ decision: RouteDecision, without refused: Set<String>) -> RoutePlan {
            RoutingTable.plan(decision, transport: .tcp, availableInterfaces: up.subtracting(refused), relaysOpen: 0, vpn: RouteVPNTests.services(work: "utun4", home: "utun5"))
        }
        let en0 = RouteTarget.interface(name: "en0")
        #expect(plan(RouteDecision(target: en0, ifUnavailable: .direct), without: ["en0"]) == .direct)
        #expect(plan(RouteDecision(target: en0, ifUnavailable: .block), without: ["en0"]) == .block)
        guard case .relay(let spec) = plan(RouteDecision(target: .vpn(serviceID: nil), ifUnavailable: .block), without: ["utun4"]) else { Issue.record("not relayed"); return }
        #expect(spec.target == .interface(name: "utun5"))
        for (choice, expected) in [(RouteUnavailable.direct, RoutePlan.direct), (.block, .block)] {
            let proxy = RouteDecision(target: .socks5(host: "10.0.0.2", port: 1080), ifUnavailable: choice)
            #expect(proxy.plan(for: .tcp, availableInterfaces: up, proxyRefused: true) == expected && proxy.plan(for: .tcp, availableInterfaces: up) != expected)
        }
    }

    @Test func theRuleIsMarkedWhenItsRouteCanNeverBeUsed() {
        func marked(_ rules: [Rule], killSwitch: Bool = false) -> [UUID?] {
            let found = ConfigurationValidator.check(configuration(rules) { $0.vpnKillSwitch = killSwitch })
            #expect(found.allSatisfy { !$0.holdsBack && $0.text.contains("en0") })
            return found.map(\.ruleID)
        }
        let wide = routed(F.rule(.allow))
        var required = wide, exempt = F.rule(.allow, app: Self.slack), nearby = routed(F.rule(.allow, server: .host("10.0.0.7")))
        (required.vpn, exempt.vpn, nearby.vpn) = (.required, .exempt, .required)
        #expect(marked([wide]).isEmpty && marked([required]) == [required.id] && marked([nearby]).isEmpty)
        #expect(marked([wide], killSwitch: true) == [wide.id] && marked([wide, exempt], killSwitch: true).isEmpty)
        var tunnelled = required
        tunnelled.routeVia = .interface(name: "utun4")
        #expect(marked([tunnelled]).isEmpty)
    }

    @Test func theLogSaysWhyTheRouteWasNotTaken() {
        Localization.inEnglish {
            let direct = RouteOutcome(kind: .refusedDirect, target: "en0"), blocked = RouteOutcome(kind: .refusedBlocked, target: "en0")
            #expect(direct.text == "direct, en0 not allowed" && blocked.text == "blocked, en0 not allowed")
            #expect(direct.explanation.contains("the rules") && blocked.explanation.contains("the rules"))
            #expect(!direct.isClosed && blocked.isClosed)
            #expect(RouteOutcome(storedKind: "refusedBlocked", target: "en0", ruleID: nil) == blocked)
        }
    }
}
