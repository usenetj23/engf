import Foundation
import Testing
@testable import ENGFCore

@Suite("Profiles that switch with a VPN") struct VPNProfileTests {
    private func profiles() -> [Profile] {
        var vpn = Profile(name: "Tunnel", sortOrder: 1)
        vpn.activatesWithVPN = true
        return [Profile(name: "Default", isFallback: true, sortOrder: 0), vpn]
    }

    private func tunneled(_ context: NetworkContext) -> NetworkContext { var c = context; c.isTunneled = true; return c }

    @Test func aTunnelSelectsTheVPNProfileAndNoTunnelDoesNot() {
        #expect(ProfileSwitcher.select(from: profiles(), for: tunneled(NetworkContext(ssid: "Home")))?.name == "Tunnel")
        #expect(ProfileSwitcher.select(from: profiles(), for: NetworkContext(ssid: "Home"))?.name == "Default")
    }

    @Test func aSplitTunnelSelectsTheVPNProfile() {
        var split = NetworkContext(isEthernet: true)
        split.isVPNServiceConnected = true
        #expect(!split.isTunneled)
        #expect(split.isVPNConnected)
        #expect(ProfileSwitcher.select(from: profiles(), for: split)?.name == "Tunnel")
    }

    @Test func onlyVPNServiceTypesCount() {
        #expect(VPNState.isVPNService(type: "PPP", subType: "L2TP"))
        #expect(VPNState.isVPNService(type: "PPP", subType: "PPTP"))
        #expect(VPNState.isVPNService(type: "IPSec", subType: nil))
        #expect(VPNState.isVPNService(type: "VPN", subType: "com.wireguard.macos"))
        #expect(!VPNState.isVPNService(type: "PPP", subType: "PPPoE"))
        #expect(!VPNState.isVPNService(type: "Ethernet", subType: nil))
        #expect(!VPNState.isVPNService(type: nil, subType: nil))
    }

    @Test func aVPNProfileComesBeforeAProfileNamingTheWiFiEvenWhenItIsLater() {
        var home = Profile(name: "Home", sortOrder: 0)
        home.wifiNetworks = ["Home"]
        var vpn = Profile(name: "Tunnel", sortOrder: 1)
        vpn.activatesWithVPN = true
        let all = [home, vpn]
        #expect(ProfileSwitcher.select(from: all, for: tunneled(NetworkContext(ssid: "Home")))?.name == "Tunnel")
        #expect(ProfileSwitcher.select(from: all, for: NetworkContext(ssid: "Home"))?.name == "Home")
    }

    @Test func aProfileBoundToNetworksTakesTheVPNConditionWhenAsked() throws {
        var bound = Profile(name: "Home", sortOrder: 0)
        let subnet = try #require(CIDR("192.168.1.0/24"))
        let signature = try #require(NetworkSignature(subnet: subnet, gatewayMAC: "aa:bb:cc:dd:ee:ff"))
        #expect(!bound.matches(tunneled(NetworkContext()), networks: [signature]))
        bound.activatesWithVPN = true
        #expect(bound.matches(tunneled(NetworkContext()), networks: [signature]))
    }

    @Test func savedProfilesWithoutTheFieldStillRead() throws {
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(Profile(name: "Old"))) as? [String: Any])
        json["activatesWithVPN"] = nil
        let decoded = try JSONDecoder().decode(Profile.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(decoded.activatesWithVPN == nil)
        #expect(decoded.subtitle() == "Manual only")
    }
}
