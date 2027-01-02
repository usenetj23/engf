import Foundation
import Testing
@testable import ENGFCore

@Suite("Judgement of a connection") struct JudgementTests {
    private typealias Seeded = RuleIndexFixture.Seeded
    private static let work = "6A1F3C2E-0B7D-4E59-9C1A-2B3D4E5F6071"

    private static func routing(connected: Bool) -> VPNRouting {
        VPNRouting(services: VPNServices([VPNService(id: work, name: "Work", interface: connected ? "utun4" : nil)]), clients: [])
    }

    private static func engine(_ r: inout Seeded) -> RuleEngine {
        var configuration = RuleCoreFixture.configuration(&r, rules: 12)
        for i in configuration.rules.indices where r.pick(2) == 0 {
            configuration.rules[i].routeVia = r.pick(3) == 0 ? .vpn(serviceID: work) : .interface(name: "en5")
            configuration.rules[i].routeIfUnavailable = r.pick(3) == 0 ? .direct : .block
        }
        var wide = Fx.rule(.allow, group: RuleIndexFixture.groups[0])
        wide.routeVia = r.pick(2) == 0 ? .vpn(serviceID: work) : .interface(name: "en5")
        wide.routeIfUnavailable = .block
        configuration.rules.append(wide)
        configuration.routingEnabled = r.pick(8) != 0
        configuration.routeViaVPN = r.pick(8) != 0
        return RuleEngine(configuration)
    }

    @Test func isTheVerdictOfTheConnectionAsItLeaves() {
        var r = Seeded(state: 71)
        var admitted = 0, guarded = 0, byOther = 0
        for _ in 0..<150 {
            let engine = Self.engine(&r)
            for request in RuleCoreFixture.requests(&r, count: 40) {
                let isActive = r.pick(2) == 0, vpn = Self.routing(connected: r.pick(4) != 0)
                var other = request
                other.host = [nil, "api.slack.com", "tracker.example.net"][r.pick(3)]
                let hasOther = r.pick(2) == 0
                func judge(_ request: ConnectionRequest, _ alternative: String?? = nil) -> RoutingTable.Judgement {
                    RoutingTable.judge(request, alternativeHost: alternative, in: engine, vpn: vpn, proxyActive: isActive, now: Fx.t0)
                }
                let judged = judge(request, hasOther ? .some(other.host) : nil), names = hasOther ? [request, other] : [request]
                #expect(judged.verdict == engine.evaluate(judged.request, now: Fx.t0))

                let alone = names.map { judge($0) }
                let isOther = hasOther && engine.isStricter(alone[1].verdict, than: alone[0].verdict)
                let chosen = alone[isOther ? 1 : 0]
                #expect(judged.isOther == isOther && judged.request == chosen.request && judged.verdict == chosen.verdict && judged.vpnRule == chosen.vpnRule)

                var expected = names[isOther ? 1 : 0]
                if let rule = judged.vpnRule {
                    let isNeeded = judged.verdict.source == .systemEssential
                    let route = RoutingTable.route(for: expected, in: engine, now: Fx.t0, vpn: vpn)
                    #expect(isActive && (judged.verdict.action == .deny || isNeeded || route?.routeRuleID == rule && route?.target == .vpn(serviceID: Self.work)))
                    expected.interface = NetworkInterface(name: "utun4", kind: .vpn)
                }
                #expect(judged.request == expected)

                let held = names.map { RoutingTable.shouldEndUnrelayed($0, in: engine, now: Fx.t0, vpn: vpn) }
                #expect(RoutingTable.shouldEndUnrelayed(request, alternativeHost: hasOther ? .some(other.host) : nil, in: engine, now: Fx.t0, vpn: vpn) == held.contains(true))
                let isLetThrough = [.allow, .ask].contains(judged.verdict.action), meetsProxy = request.transport != .icmp && request.port != 53
                #expect(judged.isGuarded == (isLetThrough && !isActive && meetsProxy && held.contains(true)))
                #expect(judged.isGuarded || judged.guardRule == nil)
                admitted += judged.vpnRule != nil && judged.verdict.action != .deny ? 1 : 0
                guarded += judged.isGuarded ? 1 : 0
                byOther += isOther ? 1 : 0
            }
        }
        #expect(admitted > 50 && guarded > 50 && byOther > 50, "\(admitted) \(guarded) \(byOther)")
    }

    @Test(arguments: [RuleAction.allow, .ask]) func aStrictQuestionDecidesOverAPlainOne(first: RuleAction) {
        var strict = Fx.rule(.ask, server: .domain("example.net"))
        strict.blocksUnlessAllowed = true
        let engine = RuleEngine(RuleEngine.Configuration(rules: [Fx.rule(first, server: .domain("example.org")), strict], groups: [Fx.group]))
        for (host, other) in [("a.example.org", "c.example.net"), ("c.example.net", "a.example.org")] {
            for isActive in [false, true] {
                let judged = RoutingTable.judge(Fx.req(host: host), alternativeHost: .some(other), in: engine, vpn: nil, proxyActive: isActive, now: Fx.t0)
                #expect(judged.request.host == "c.example.net" && judged.verdict.matchedRuleID == strict.id && engine.requiresAllow(judged.verdict))
            }
        }
        let plain = engine.evaluate(Fx.req(host: "a.example.org"), now: Fx.t0), other = engine.evaluate(Fx.req(host: "c.example.net"), now: Fx.t0)
        #expect(engine.isStricter(other, than: plain) && !engine.isStricter(plain, than: other) && !engine.isStricter(other, than: other))
    }

    @Test(arguments: [false, true]) func aDoubtedStarterOnlyTightens(byAncestor: Bool) {
        let starter = ResponsibleApp(name: "node", bundleID: nil, path: "/opt/homebrew/bin/node", signing: .adHoc)
        var request = Fx.req(host: "a.test")
        if byAncestor { request.app.ancestors = [starter] } else { request.app.responsible = starter }
        func action(_ kind: RuleAction, rest: RuleAction, isDoubted: Bool) -> RuleAction {
            var rule = Fx.rule(kind)
            rule.condition.via = starter.identity.ref()
            rule.condition.viaAnyDepth = byAncestor ? true : nil
            let engine = RuleEngine(RuleEngine.Configuration(rules: [rule, Fx.rule(rest)], groups: [Fx.group]))
            return RoutingTable.judge(request, in: engine, vpn: nil, proxyActive: false, isStarterDoubted: isDoubted, now: Fx.t0).verdict.action
        }
        #expect(action(.allow, rest: .deny, isDoubted: false) == .allow, "the rule applies at all")
        #expect(action(.allow, rest: .deny, isDoubted: true) == .deny)
        #expect(action(.allow, rest: .ask, isDoubted: true) == .ask)
        #expect(action(.deny, rest: .allow, isDoubted: true) == .deny)
        #expect(action(.ask, rest: .allow, isDoubted: true) == .ask)
        #expect(action(.allow, rest: .allow, isDoubted: true) == .allow)
    }

    @Test func withoutTheLibraryNothingIsLetThrough() {
        let configuration = RuleEngine.Configuration(rules: [Fx.rule(.allow)], groups: [Fx.group], mode: .silentAllow)
        let engine = RuleEngine(configuration, core: nil)
        let judged = RoutingTable.judge(Fx.req(host: "a.test"), alternativeHost: .some("b.test"), in: engine, vpn: nil, proxyActive: false, now: Fx.t0)
        #expect(judged.verdict.action == .deny && judged.vpnRule == nil)
    }
}
