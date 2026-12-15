import Foundation
import Testing
@testable import ENGFCore

@Suite("Extra local ranges and subnet broadcast") struct LocalRangesTests {
    typealias F = Fx

    private func rule(_ server: ServerMatcher) -> Rule {
        Rule(action: .allow, condition: RuleCondition(server: server), createdAt: Date(), groupID: F.group.id)
    }

    private func verdict(_ request: ConnectionRequest, server: ServerMatcher, ranges: [String] = []) -> RuleAction {
        var configuration = RuleEngine.Configuration(rules: [rule(server)], groups: [F.group], mode: .silentDeny)
        configuration.localRanges = ranges
        return RuleEngine(configuration).evaluate(request).action
    }

    private func request(_ ip: String, broadcast: Bool = false, direction: TrafficDirection = .outgoing) -> ConnectionRequest {
        ConnectionRequest(app: F.node, host: nil, ip: ip, port: 9, transport: .udp, direction: direction,
                          onSubnetBroadcast: broadcast)
    }

    @Test func aRangeTheUserCountsAsLocalMatchesTheLocalNetwork() {
        #expect(verdict(request("100.64.3.4"), server: .network(.localNetwork)) == .deny)
        #expect(verdict(request("100.64.3.4"), server: .network(.localNetwork), ranges: ["100.64.0.0/10"]) == .allow)
        #expect(verdict(request("8.8.8.8"), server: .network(.localNetwork), ranges: ["100.64.0.0/10"]) == .deny)
    }

    @Test func aSingleAddressAndAnInvalidEntry() {
        #expect(verdict(request("203.0.113.7"), server: .network(.localNetwork), ranges: ["nonsense", "203.0.113.7"]) == .allow)
        #expect(verdict(request("203.0.113.8"), server: .network(.localNetwork), ranges: ["nonsense", "203.0.113.7"]) == .deny)
    }

    @Test func aRangeThatCoversMostOfTheInternetIsIgnored() {
        for range in ["0.0.0.0/0", "::/0", "0.0.0.0/7", "8000::/15", "64.0.0.0/2"] {
            #expect(verdict(request("8.8.8.8"), server: .network(.localNetwork), ranges: [range]) == .deny)
            #expect(verdict(request("2001:4860:4860::8888"), server: .network(.localNetwork), ranges: [range]) == .deny)
        }
        #expect(verdict(request("11.1.2.3"), server: .network(.localNetwork), ranges: ["11.0.0.0/8"]) == .allow)
        #expect(verdict(request("2a00:1::1"), server: .network(.localNetwork), ranges: ["2a00::/16"]) == .allow)
    }

    @Test func theSubnetsOwnBroadcastAddressIsBroadcast() {
        #expect(verdict(request("192.168.1.255", broadcast: true), server: .network(.broadcast)) == .allow)
        #expect(verdict(request("192.168.1.255"), server: .network(.broadcast)) == .deny)
        #expect(verdict(request("255.255.255.255"), server: .network(.broadcast)) == .allow)
    }

    @Test func aHostOfTheSubnetIsNotBroadcast() {
        #expect(verdict(request("192.168.1.20"), server: .network(.broadcast)) == .deny)
    }

    @Test func incomingFromAnExtraRangeIsLocalIncoming() {
        var configuration = RuleEngine.Configuration(groups: [F.group], profile: Profile(name: "p", incomingDefault: .deny, enabledGroupIDs: [F.group.id]),
                                                     mode: .silentDeny, allowIncomingFromLocalNetwork: true)
        let incoming = request("100.64.3.4", direction: .incoming)
        #expect(RuleEngine(configuration).evaluate(incoming).action == .deny)
        configuration.localRanges = ["100.64.0.0/10"]
        #expect(RuleEngine(configuration).evaluate(incoming).action == .allow)
    }

    @Test func rangesSurviveEncodingAndAnOlderConfigurationHasNone() throws {
        var configuration = RuleEngine.Configuration()
        configuration.localRanges = ["100.64.0.0/10"]
        let data = try JSONEncoder().encode(configuration)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: data).localRanges == ["100.64.0.0/10"])
        var json = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        json["localRanges"] = nil
        let old = try JSONSerialization.data(withJSONObject: json)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: old).localRanges.isEmpty)
    }

    @Test func endpointCarriesTheBroadcastFlagIntoTheRequest() {
        let endpoint = Endpoint(host: nil, ip: "192.168.1.255", port: 9, transport: .udp, onLocalSubnet: true, onBroadcast: true)
        #expect(ConnectionRequest(app: F.node, endpoint: endpoint).onSubnetBroadcast)
    }
}
