import Foundation
import Testing
@testable import ENGFCore

@Suite("Who blocked it, and which conditions failed") struct RuleAttributionTests {
    let group = RuleGroup(name: "g")
    let app = AppIdentity(name: "rdp", path: "/opt/rdp", signing: .adHoc)
    let tunnel = NetworkInterface(name: "utun4", kind: .vpn)
    var ref: AppRef { AppRef(name: "rdp", path: "/opt/rdp", identifyBy: .path) }

    func rdpRule(vpn: VPNPolicy? = .required, action: RuleAction = .allow) -> Rule {
        var rule = Rule(action: action, condition: RuleCondition(app: .app(ref), server: .cidr(CIDR("10.87.200.208")!), port: .single(3389)),
                        groupID: group.id)
        rule.vpn = vpn
        return rule
    }

    var blockAll: Rule { Rule(action: .deny, condition: RuleCondition(direction: .both), groupID: group.id) }

    func request(over interface: NetworkInterface = .ethernet, port: UInt16 = 3389) -> ConnectionRequest {
        ConnectionRequest(app: app, host: nil, ip: "10.87.200.208", port: port, interface: interface)
    }

    func engine(_ rules: [Rule], mode: OperatingMode = .silentAllow, groups: [RuleGroup]? = nil, profile: Profile? = nil) -> RuleEngine {
        RuleEngine(RuleEngine.Configuration(rules: rules, groups: groups ?? [group], profile: profile, mode: mode))
    }

    @Test func aBlockThatHappensAnywayIsNotPutOnTheVPNRule() {
        let rdp = rdpRule()
        let all = blockAll
        let verdict = engine([rdp, all]).evaluate(request())
        #expect(verdict.action == .deny)
        #expect(verdict.matchedRuleID == all.id)
        let byMode = engine([rdp], mode: .silentDeny).evaluate(request())
        #expect(byMode.action == .deny && byMode.matchedRuleID == nil)
    }

    @Test func theVPNRuleIsNamedWhenItAloneStopsTheConnection() {
        let rdp = rdpRule()
        let verdict = engine([rdp], mode: .silentAllow).evaluate(request())
        #expect(verdict.action == .deny && verdict.matchedRuleID == rdp.id)
        #expect(verdict.reason.hasPrefix("Only through VPN:"))
        let broad = Rule(action: .allow, condition: RuleCondition(app: .app(ref)), groupID: group.id)
        #expect(engine([rdp, broad], mode: .silentDeny).evaluate(request()).matchedRuleID == rdp.id)
        #expect(engine([rdp], mode: .alert).evaluate(request()).matchedRuleID == rdp.id)
        #expect(engine([rdp, blockAll]).evaluate(request(over: tunnel)).matchedRuleID == rdp.id)
    }

    @Test func manyFailingVPNRulesNeedOneMorePassAndNameTheFirst() {
        let many = (0..<500).map { i -> Rule in
            var rule = rdpRule()
            rule.createdAt = Date(timeIntervalSince1970: TimeInterval(i))
            return rule
        }
        let verdict = engine(many, mode: .silentAllow).evaluate(request())
        #expect(verdict.action == .deny)
        #expect(many.contains { $0.id == verdict.matchedRuleID })
        let all = blockAll
        #expect(engine(many + [all]).evaluate(request()).matchedRuleID == all.id)
        let vpnOnly = rdpRule()
        var exitOnly = rdpRule(vpn: nil)
        exitOnly.exitCountry = ExitCountryRule(countries: ["PL"])
        var configuration = RuleEngine.Configuration(rules: [exitOnly, vpnOnly], groups: [group], mode: .silentAllow)
        configuration.exitCountries = ["en5": "DE"]
        #expect(RuleEngine(configuration).evaluate(request()).matchedRuleID == vpnOnly.id)
    }

    @Test func theActionNeverChangesOnlyTheSource() {
        for mode in [OperatingMode.silentAllow, .silentDeny, .alert] {
            for rules in [[rdpRule()], [rdpRule(), blockAll], [rdpRule(action: .deny)]] {
                #expect(engine(rules, mode: mode).evaluate(request()).action == .deny)
            }
        }
    }

    @Test func aBlockByAnExitCountryRuleThatHappensAnywayIsNotPutOnIt() {
        var guarded = rdpRule(vpn: nil)
        guarded.exitCountry = ExitCountryRule(countries: ["PL"])
        let all = blockAll
        var configuration = RuleEngine.Configuration(rules: [guarded, all], groups: [group], mode: .silentAllow)
        configuration.exitCountries = ["en1": "DE"]
        let request = ConnectionRequest(app: app, host: nil, ip: "203.0.113.5", port: 3389, interface: NetworkInterface(name: "en1", kind: .ethernet))
        var allowed = guarded
        allowed.condition.server = .any
        configuration.rules = [allowed, all]
        #expect(RuleEngine(configuration).evaluate(request).matchedRuleID == all.id, "the catch-all blocks it anyway")
        configuration.rules = [allowed]
        let verdict = RuleEngine(configuration).evaluate(request)
        #expect(verdict.action == .deny && verdict.matchedRuleID == allowed.id, "the guard alone stops it: Silent Allow would let it out")
        #expect(verdict.reason.hasPrefix("Exit country:"))
        configuration.mode = .silentDeny
        #expect(RuleEngine(configuration).evaluate(request).matchedRuleID == nil, "the mode blocks it anyway")
    }

    @Test func theFailedConditionIsMarkedAndTheRestAreMet() throws {
        let rdp = rdpRule()
        let all = blockAll
        let explained = engine([rdp, all]).explain(request())
        #expect(explained.first?.rule.id == all.id && explained.first?.decided == true)
        let vpnRule = try #require(explained.first { $0.rule.id == rdp.id })
        #expect(!vpnRule.decided)
        #expect(vpnRule.failed.map(\.kind) == [.vpn])
        #expect(vpnRule.checks.filter(\.passed).map(\.kind) == [.application, .server, .port, .direction])
    }

    @Test func aRuleOutsideTheProfileSaysSo() throws {
        let other = RuleGroup(name: "Work only")
        var rdp = rdpRule(vpn: nil)
        rdp.groupID = other.id
        let profile = Profile(name: "Hotel", enabledGroupIDs: [group.id])
        let explained = engine([rdp, blockAll], groups: [group, other], profile: profile).explain(request())
        let rule = try #require(explained.first { $0.rule.id == rdp.id })
        #expect(rule.failed.map(\.kind) == [.inProfile])
    }

    @Test func rulesForOtherApplicationsOrFarOffAreLeftOut() {
        let other = Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: "x", path: "/opt/x", identifyBy: .path))), groupID: group.id)
        var far = rdpRule(vpn: nil)
        far.condition.port = .single(22)
        far.condition.transport = .udp
        far.condition.direction = .incoming
        let explained = engine([other, far]).explain(request())
        #expect(explained.isEmpty)
    }
}
