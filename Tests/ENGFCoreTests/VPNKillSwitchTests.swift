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
        #expect(verdict([guarded], ip: "10.22.200.208").action == .deny)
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
        #expect(verdict([], ip: "10.22.200.208", wholeMac: true).action == .deny)
        #expect(verdict([]).action == .allow)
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
