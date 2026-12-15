import Foundation
import Testing
@testable import ENGFUI
@testable import ENGFCore

@Suite("Profile switching, retest") @MainActor struct ProfileSwitchingRegressionTests {
    static let homeSig = NetworkSignature(subnet: CIDR("192.168.1.0/24")!, gatewayMAC: "aa:bb:cc:00:00:01")!
    static let hotelSig = NetworkSignature(subnet: CIDR("10.10.0.0/16")!, gatewayMAC: "aa:bb:cc:00:00:02")!
    static let homeNet = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: "aa:bb:cc:00:00:01")])
    static let hotelNet = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "10.10.0.1", mac: "aa:bb:cc:00:00:02")])

    static func home() -> NetworkContext { var c = NetworkContext(ssid: "HomeNet", signatures: [homeSig]); c.fingerprint = homeNet; return c }
    static func hotel(tunneled: Bool = false) -> NetworkContext {
        var c = NetworkContext(ssid: "Hotel Guest", signatures: [hotelSig]); c.fingerprint = hotelNet; c.isTunneled = tunneled; return c
    }

    func model() -> (AppModel, home: UUID, vpn: UUID, fallback: UUID) {
        let m = AppModel.preview
        let fallback = m.activeProfileID!
        var home = m.addProfile(name: "Home"); home.autoSwitch = true; m.updateProfile(home)
        m.profileNetworks[home.id] = [Self.homeSig]
        var vpn = m.addProfile(name: "VPN"); vpn.autoSwitch = true; vpn.activatesWithVPN = true; m.updateProfile(vpn)
        m.switchProfile(home.id)
        return (m, home.id, vpn.id, fallback)
    }

    @Test func launchInHotelWithVPNUpThenDropRestoresHome() {
        let (m, home, vpn, fallback) = model()
        m.networkChanged(Self.hotel(tunneled: true))
        #expect(m.activeProfileID == vpn)
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == fallback)
        #expect(!(m.activeProfileID == home && m.engineConfiguration.profileNetwork == Self.hotelNet))
    }

    @Test func vpnUpAtHomeHotelBackHomeDropRestoresHome() {
        let (m, home, _, _) = model()
        m.networkChanged(Self.home())
        var t = Self.home(); t.isTunneled = true
        m.networkChanged(t)
        m.networkChanged(Self.hotel(tunneled: true))
        m.networkChanged(t)
        m.networkChanged(Self.home())
        #expect(m.activeProfileID == home)
    }

    @Test func vpnUpInHotelMoveHomeDropGivesHome() {
        let (m, home, _, _) = model()
        m.networkChanged(Self.hotel())
        m.networkChanged(Self.hotel(tunneled: true))
        var t = Self.home(); t.isTunneled = true
        m.networkChanged(t)
        m.networkChanged(Self.home())
        #expect(m.activeProfileID == home)
    }

    @Test func vpnUpAtHomeDropInHotelGivesFallback() {
        let (m, _, _, fallback) = model()
        m.networkChanged(Self.home())
        var t = Self.home(); t.isTunneled = true
        m.networkChanged(t)
        m.networkChanged(Self.hotel(tunneled: true))
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == fallback)
        #expect(m.engineConfiguration.profileNetwork == Self.hotelNet)
    }

    @Test func unresolvedRouterMACsMakeDifferentNetworksLookTheSame() {
        let a = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: nil)])
        var config = RuleEngine.Configuration()
        config.unknownNetworkProfile = Profile(name: "Fallback", isFallback: true)
        config.profileNetwork = a
        let hotelUnresolved = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: nil)])
        #expect(!ConfigurationGate.trustsProfile(config, currentNetwork: hotelUnresolved))
    }

    @Test func emptyFingerprintIsTrustedOnAnyNetworkWithoutARouter() {
        var config = RuleEngine.Configuration()
        config.unknownNetworkProfile = Profile(name: "Fallback", isFallback: true)
        config.profileNetwork = ""
        #expect(!ConfigurationGate.trustsProfile(config, currentNetwork: ""))
    }

    @Test func appConfirmsAnUnresolvedFingerprint() {
        let m = AppModel.preview
        var home = m.addProfile(name: "Home"); home.autoSwitch = true; home.wifiNetworks = ["HomeNet"]; m.updateProfile(home)
        var c = NetworkContext(ssid: "HomeNet", subnets: [CIDR("192.168.1.0/24")!])
        c.fingerprint = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: nil)])
        m.networkChanged(c)
        #expect(m.activeProfileID == home.id)
        #expect(m.engineConfiguration.profileNetwork?.contains("?") == true)
    }

    @Test func scheduledHomeInHotelIsTrustedByTheFilter() {
        let (m, home, _, _) = model()
        m.scheduledProfileID = home
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == home)
        #expect(m.engineConfiguration.profileNetwork == Self.hotelNet, "design: an open schedule puts Home in force in a hotel")
    }

    @Test func manualHomeInHotelIsTrustedUntilTheNetworkChanges() {
        let (m, home, _, fallback) = model()
        m.networkChanged(Self.hotel())
        m.switchProfile(home, by: .user)
        #expect(m.engineConfiguration.profileNetwork == Self.hotelNet)
        var other = NetworkContext(ssid: "Other", signatures: [NetworkSignature(subnet: CIDR("10.30.0.0/16")!, gatewayMAC: "aa:bb:cc:00:00:09")!])
        other.fingerprint = "en0 10.30.0.1 aa:bb:cc:00:00:09"
        m.networkChanged(other)
        #expect(m.activeProfileID == fallback)
    }

    @Test func secondInterfaceResolvingLateNeverSelectsHome() {
        let (m, _, _, fallback) = model()
        m.networkChanged(Self.home())
        var both = Self.home(); both.isEthernet = true; both.subnets = [Self.homeSig.subnet, Self.hotelSig.subnet]
        m.networkChanged(both)
        #expect(m.activeProfileID == fallback)
        both.signatures = [Self.homeSig, Self.hotelSig]
        m.networkChanged(both)
        #expect(m.activeProfileID == fallback)
    }

    @Test func unknownNetworkQuestionIsNotRepeatedAfterADismissal() {
        let (m, _, _, _) = model()
        m.updateSettings { $0.askOnUnknownNetwork = true }
        m.networkChanged(Self.home())
        m.networkChanged(Self.hotel())
        #expect(m.unknownNetworkQuestion != nil)
        m.answerUnknownNetwork(nil)
        m.networkChanged(NetworkContext())
        m.networkChanged(Self.hotel())
        var dhcp = Self.hotel(); dhcp.subnets = [CIDR("10.11.0.0/16")!]
        m.networkChanged(dhcp)
        #expect(m.unknownNetworkQuestion == nil)
    }
}
