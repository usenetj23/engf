import Foundation
import Testing
@testable import ENGFCore

@Suite("Expressions out of time") struct LateExpressionTests {
    private static let host = String(repeating: "a", count: 60) + ".example.com"
    private static let request = Fx.req(host: host)

    private func engine(_ rules: [Rule], mode: OperatingMode = .silentAllow) -> RuleEngine {
        let slow = (1...6).map { Fx.rule(.pass, server: .regex("(a+)+\($0)\\.example\\.com")) }
        var c = FilterConfiguration(rules: slow + rules, groups: [Fx.group], mode: mode)
        c.routingEnabled = true
        return RuleEngine(c)
    }

    @Test func aQuestionDoesNotReplaceADenial() {
        let asks = Fx.rule(.ask, server: .regex("harmless.*"))
        #expect(engine([asks, Fx.rule(.deny)]).evaluate(Self.request, now: Fx.t0).action == .deny)
        #expect(engine([asks, Fx.rule(.allow)]).evaluate(Self.request, now: Fx.t0).action == .ask)
    }

    @Test func onlyThroughVPNStillHolds() {
        var allow = Fx.rule(.allow, server: .regex("harmless.*"))
        allow.vpn = .required
        #expect(engine([allow]).evaluate(Self.request, now: Fx.t0).action == .deny)
    }

    @Test func aRouteWithBlockStillHolds() {
        func rule(_ server: ServerMatcher, _ interface: String, block: Bool) -> Rule {
            var rule = Fx.rule(.allow, server: server)
            (rule.routeVia, rule.routeIfUnavailable) = (.interface(name: interface), block ? .block : .direct)
            return rule
        }
        func route(_ rules: [Rule]) -> RouteDecision? { RoutingTable.route(for: Self.request, in: engine(rules), now: Fx.t0) }
        let late = rule(.regex("harmless.*"), "en7", block: true), any = rule(.any, "en8", block: false)
        #expect(route([late])?.routeRuleID == late.id && route([late])?.ifUnavailable == .block)
        #expect(route([any, late])?.routeRuleID == late.id)
        #expect(route([rule(.regex("harmless.*"), "en7", block: false)]) == nil)
        #expect(route([any, rule(.regex("harmless.*"), "en7", block: false)])?.routeRuleID == any.id)
        let sure = rule(.any, "en9", block: true), narrow = rule(.host(Self.host), "en8", block: false)
        #expect(route([sure, late])?.ifUnavailable == .block)
        #expect(route([narrow, late])?.routeRuleID == narrow.id)
    }

    @Test func aNameThatTakesTooLongDoesNotOpenAKillSwitch() {
        for length in [28, 40, 60] {
            let request = Fx.req(host: String(repeating: "a", count: length) + "b.example")
            func engine(_ change: (inout Rule) -> Void) -> RuleEngine {
                var rule = Fx.rule(.allow, server: .regex("(a+)+c.*|a+b[.]example"))
                change(&rule)
                var c = FilterConfiguration(rules: [rule], groups: [Fx.group], mode: .silentAllow)
                c.routingEnabled = true
                return RuleEngine(c)
            }
            let routed = engine { ($0.routeVia, $0.routeIfUnavailable) = (.interface(name: "utun4"), .block) }
            #expect(RoutingTable.route(for: request, in: routed, now: Fx.t0)?.ifUnavailable == .block, "\(length)")
            #expect(RoutingTable.unguardedKillSwitch(request, in: routed, now: Fx.t0) != nil)
            #expect(RoutingTable.killSwitchForUnknownProgram(request, in: routed) != nil)
            #expect(engine { $0.vpn = .required }.evaluate(request, now: Fx.t0).action == .deny)
            #expect(engine { $0.exitCountry = ExitCountryRule(countries: ["CH"]) }.evaluate(request, now: Fx.t0).action == .deny)
        }
    }
}
