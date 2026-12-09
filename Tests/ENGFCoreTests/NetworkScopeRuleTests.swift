import Foundation
import Testing
@testable import ENGFCore

@Suite("Rules for the local network") struct NetworkScopeRuleTests {
    typealias F = Fx

    private func matches(_ scope: NetworkScope, _ ip: String) -> Bool {
        let rule = F.rule(.deny, server: .network(scope))
        let request = ConnectionRequest(app: F.req().app, host: nil, ip: ip, port: 443)
        return RuleEngine(.init(rules: [rule], groups: [F.group])).evaluate(request).matchedRuleID == rule.id
    }

    @Test(arguments: ["10.1.2.3", "192.168.0.7", "172.20.0.1", "169.254.1.1", "127.0.0.1", "fe80::1", "fd00::5", "::1",
                      "224.0.0.251", "ff02::fb", "255.255.255.255"])
    func localNetworkCovers(ip: String) { #expect(matches(.localNetwork, ip)) }

    @Test(arguments: ["8.8.8.8", "172.32.0.1", "2001:db8::1"])
    func localNetworkLeavesOut(ip: String) { #expect(!matches(.localNetwork, ip)) }

    @Test func narrowerScopes() {
        #expect(matches(.multicast, "239.255.255.250") && matches(.multicast, "ff02::1") && !matches(.multicast, "192.168.0.1"))
        #expect(matches(.broadcast, "255.255.255.255") && !matches(.broadcast, "192.168.0.255"))
        #expect(matches(.bonjour, "224.0.0.251") && matches(.bonjour, "ff02::fb") && !matches(.bonjour, "224.0.0.1"))
    }

    @Test func aRangeAndAnAddressBeatTheLocalNetworkAndItBeatsAny() {
        let anywhere = F.rule(.deny)
        let local = F.rule(.allow, server: .network(.localNetwork))
        let range = F.rule(.deny, server: .cidr(CIDR("192.168.0.0/16")!))
        let request = ConnectionRequest(app: F.req().app, host: nil, ip: "192.168.0.7", port: 443)
        #expect(RuleEngine(.init(rules: [anywhere, local], groups: [F.group])).evaluate(request).matchedRuleID == local.id)
        #expect(RuleEngine(.init(rules: [local, range], groups: [F.group])).evaluate(request).matchedRuleID == range.id)
    }

    @Test func bonjourBeatsMulticastAndTheLocalNetwork() {
        let rules = [NetworkScope.localNetwork, .multicast, .bonjour].map { F.rule(.deny, server: .network($0)) }
        let request = ConnectionRequest(app: F.req().app, host: nil, ip: "224.0.0.251", port: 5353)
        #expect(RuleEngine(.init(rules: rules, groups: [F.group])).evaluate(request).matchedRuleID == rules[2].id)
    }

    @Test(arguments: NetworkScope.allCases)
    func survivesSaving(scope: NetworkScope) throws {
        let matcher = ServerMatcher.network(scope)
        #expect(try JSONDecoder().decode(ServerMatcher.self, from: JSONEncoder().encode(matcher)) == matcher)
    }
}
