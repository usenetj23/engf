import Foundation
import Testing
@testable import ENGFCore

@Suite("On-link scope") struct OnLinkScopeTests {
    typealias F = Fx

    static let rule = Rule(action: .allow, condition: RuleCondition(server: .network(.onLink), direction: .incoming),
                           createdAt: Date(), groupID: F.group.id)

    static func request(ip: String, onLink: Bool = false, interface: NetworkInterface = .wifi) -> ConnectionRequest {
        ConnectionRequest(app: F.node, host: nil, ip: ip, port: 40000, transport: .tcp, direction: .incoming, interface: interface,
                          onLocalSubnet: onLink, localPort: 22, onLinkSubnet: onLink)
    }

    private func verdict(_ request: ConnectionRequest) -> RuleAction {
        let profile = Profile(name: "Cafe", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        return RuleEngine(rules: [Self.rule], groups: [F.group], profile: profile, mode: .silentDeny,
                          allowIncomingFromLocalNetwork: false).evaluate(request).action
    }

    @Test func aHostOnASubnetOfAWiFiOrEthernetInterfaceMatches() {
        #expect(verdict(Self.request(ip: "192.168.1.20", onLink: true)) == .allow)
        #expect(verdict(Self.request(ip: "2405:4802:33:b330::5", onLink: true, interface: .ethernet)) == .allow)
    }

    @Test func aPrivateAddressFromElsewhereDoesNot() {
        #expect(verdict(Self.request(ip: "10.22.200.144")) == .deny)
    }

    @Test func multicastBroadcastAndLoopbackNeverMatch() {
        for ip in ["224.0.0.251", "ff02::fb", "255.255.255.255", "127.0.0.1", "::1"] {
            #expect(verdict(Self.request(ip: ip, onLink: true)) == .deny, "\(ip)")
        }
    }

    @Test func linkLocalCountsOnlyOnWiFiOrEthernet() {
        #expect(verdict(Self.request(ip: "fe80::1445:e7af:397e:97c", interface: NetworkInterface(name: "en14", kind: .ethernet))) == .allow)
        #expect(verdict(Self.request(ip: "169.254.3.4", interface: .wifi)) == .allow)
        for name in ["awdl0", "llw0", "bridge0", "feth0", "utun3"] {
            let other = NetworkInterface(name: name, kind: name.hasPrefix("utun") ? .vpn : .other)
            #expect(verdict(Self.request(ip: "fe80::1", interface: other)) == .deny, "\(name)")
        }
    }

    @Test func theScopeIsNarrowerThanTheLocalNetwork() {
        let wide = RuleCondition(server: .network(.localNetwork), direction: .incoming).specificity
        let narrow = RuleCondition(server: .network(.onLink), direction: .incoming).specificity
        #expect(narrow > wide)
    }
}
