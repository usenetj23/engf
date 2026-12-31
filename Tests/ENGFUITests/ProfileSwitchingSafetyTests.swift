import Foundation
import Testing
@testable import ENGFUI
@testable import ENGFCore

@Suite("Profile switching never trusts Home in a hotel") @MainActor struct ProfileSwitchingSafetyTests {
    static let homeSig = NetworkSignature(subnet: CIDR("192.168.1.0/24")!, gatewayMAC: "aa:bb:cc:00:00:01")!
    static let hotelSig = NetworkSignature(subnet: CIDR("10.10.0.0/16")!, gatewayMAC: "aa:bb:cc:00:00:02")!
    static let hotel2Sig = NetworkSignature(subnet: CIDR("10.20.0.0/16")!, gatewayMAC: "aa:bb:cc:00:00:03")!
    static let hotspotSig = NetworkSignature(subnet: CIDR("172.20.10.0/28")!, gatewayMAC: "aa:bb:cc:00:00:04")!

    static let homeNet = "en0 192.168.1.1 aa:bb:cc:00:00:01"
    static let hotelNet = "en0 10.10.0.1 aa:bb:cc:00:00:02"

    static func home(ssid: String? = "HomeNet") -> NetworkContext {
        var c = NetworkContext(ssid: ssid, signatures: [homeSig]); c.fingerprint = homeNet; return c
    }
    static func hotel() -> NetworkContext {
        var c = NetworkContext(ssid: "Hotel Guest", signatures: [hotelSig]); c.fingerprint = hotelNet; return c
    }

    func boundHomeActive() -> (AppModel, home: UUID, fallback: UUID) {
        let m = AppModel.preview
        let fallback = m.activeProfileID!
        var home = m.addProfile(name: "Home")
        home.autoSwitch = true
        m.updateProfile(home)
        m.profileNetworks[home.id] = [Self.homeSig]
        m.switchProfile(home.id)
        return (m, home.id, fallback)
    }

    @Test func atLaunchTheFallbackOnEthernetGivesWayToAnotherProfile() {
        let m = AppModel.preview
        let fallback = m.activeProfileID!
        var f = m.profiles.first { $0.id == fallback }!
        f.autoSwitch = true; f.activatesOnEthernet = true
        m.updateProfile(f)
        var home = m.addProfile(name: "Home")
        home.autoSwitch = true; home.activatesOnEthernet = true
        m.updateProfile(home)
        m.switchProfile(fallback)
        m.networkChanged(NetworkContext(ssid: nil, isEthernet: true, signatures: [Self.homeSig]))
        #expect(m.activeProfileID == home.id)
    }

    @Test func twoKnownNetworksOfTwoProfilesGiveTheFirstOfThem() {
        let (m, home, fallback) = boundHomeActive()
        var phone = m.addProfile(name: "Phone")
        phone.autoSwitch = true
        m.updateProfile(phone)
        m.profileNetworks[phone.id] = [Self.hotspotSig]
        m.networkChanged(NetworkContext(ssid: nil, signatures: [Self.homeSig, Self.hotspotSig]))
        let first = m.profiles.filter { $0.id == home || $0.id == phone.id }.min { $0.sortOrder < $1.sortOrder }?.id
        #expect(m.activeProfileID == first && m.activeProfileID != fallback)
        m.networkChanged(NetworkContext(ssid: nil, signatures: [Self.homeSig, Self.hotspotSig, Self.hotelSig]))
        #expect(m.activeProfileID == fallback)
    }

    @Test func aBoundProfileAlsoTakesAHotspotOrAVPNWhenAsked() {
        var home = Profile(name: "Home")
        home.autoSwitch = true
        let bound: Set<NetworkSignature> = [Self.homeSig]
        var hotspot = NetworkContext(ssid: nil, signatures: [Self.hotspotSig]); hotspot.isExpensive = true
        var tunnel = Self.hotel(); tunnel.isTunneled = true
        #expect(!home.matches(hotspot, networks: bound) && !home.matches(tunnel, networks: bound))
        home.activatesOnHotspot = true
        home.activatesWithVPN = true
        #expect(home.matches(hotspot, networks: bound) && home.matches(tunnel, networks: bound))
        home.wifiNetworks = ["Hotel Guest"]
        #expect(!home.matches(Self.hotel(), networks: bound))
    }

    func ssidHomeActive() -> (AppModel, home: UUID, fallback: UUID) {
        let m = AppModel.preview
        let fallback = m.activeProfileID!
        var home = m.addProfile(name: "Home")
        home.autoSwitch = true
        home.wifiNetworks = ["HomeNet"]
        m.updateProfile(home)
        m.switchProfile(home.id)
        return (m, home.id, fallback)
    }


    @Test func launchOnUnknownBoundNetworkGivesFallback() {
        let (m, _, fallback) = boundHomeActive()
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == fallback)
    }

    @Test func launchOnHotelWithSameSSIDAsHomeGivesFallbackWhenBound() {
        let (m, _, fallback) = boundHomeActive()
        m.networkChanged(NetworkContext(ssid: "HomeNet", signatures: [Self.hotelSig]))
        #expect(m.activeProfileID == fallback)
    }

    @Test func launchOnBoundHomeKeepsHome() {
        let (m, home, _) = boundHomeActive()
        m.networkChanged(Self.home())
        #expect(m.activeProfileID == home)
    }

    @Test func launchBeforeGatewaysAreKnownGivesFallbackThenHome() {
        let (m, home, fallback) = boundHomeActive()
        m.networkChanged(NetworkContext(ssid: "HomeNet", subnets: [Self.homeSig.subnet]))
        #expect(m.activeProfileID == fallback)
        m.networkChanged(Self.home())
        #expect(m.activeProfileID == home)
    }

    @Test func beforeFirstReportTheFilterIsNotToldTheProfileWasChosen() {
        let (m, _, fallback) = boundHomeActive()
        let c = m.engineConfiguration
        #expect(c.unknownNetworkProfile?.id == fallback)
        #expect(c.profileNetwork == nil)
        #expect(!ConfigurationGate.trustsProfile(c, currentNetwork: Self.homeNet))
    }

    @Test func launchWithEmptyContextGivesFallback() {
        let (m, _, fallback) = ssidHomeActive()
        m.networkChanged(NetworkContext())
        #expect(m.activeProfileID == fallback)
    }


    @Test func homeHotelHome() {
        let (m, home, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == fallback)
        m.networkChanged(Self.home())
        #expect(m.activeProfileID == home)
    }

    @Test func wifiToEthernetAndBack() {
        let (m, home, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        m.networkChanged(NetworkContext(isEthernet: true, signatures: [Self.hotelSig]))
        #expect(m.activeProfileID == fallback)
        m.networkChanged(NetworkContext(isEthernet: true, signatures: [Self.homeSig]))
        #expect(m.activeProfileID == home)
    }

    @Test func homeWifiPlusForeignEthernetIsNotHome() {
        let (m, _, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        m.networkChanged(NetworkContext(ssid: "HomeNet", isEthernet: true, signatures: [Self.homeSig, Self.hotelSig]))
        #expect(m.activeProfileID == fallback)
    }

    @Test func homeWifiPlusUnresolvedSecondInterfaceIsNotHome() {
        let (m, _, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        m.networkChanged(NetworkContext(ssid: "HomeNet", isEthernet: true, signatures: [Self.homeSig],
                                        subnets: [Self.homeSig.subnet, Self.hotspotSig.subnet]))
        #expect(m.activeProfileID == fallback)
    }

    @Test func networkDisappearsGivesFallback() {
        let (m, _, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        m.networkChanged(NetworkContext())
        #expect(m.activeProfileID == fallback)
    }

    @Test func gatewayMACChangeOnBoundHomeLeavesHome() {
        let (m, _, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        let spoofed = NetworkSignature(subnet: Self.homeSig.subnet, gatewayMAC: "de:ad:be:ef:00:01")!
        m.networkChanged(NetworkContext(ssid: "HomeNet", signatures: [spoofed]))
        #expect(m.activeProfileID == fallback)
    }

    @Test func manualChoiceSurvivesEthernetToOtherEthernetWhenNothingIsBound() {
        let (m, home, _) = ssidHomeActive()
        m.networkChanged(NetworkContext(isEthernet: true, signatures: [Self.hotelSig], subnets: [Self.hotelSig.subnet]))
        m.switchProfile(home, by: .user)
        m.networkChanged(NetworkContext(isEthernet: true, signatures: [Self.hotel2Sig], subnets: [Self.hotel2Sig.subnet]))
        #expect(m.activeProfileID != home)
    }

    @Test func manualChoiceSurvivesIdenticalReportButNotRealChange() {
        let (m, home, fallback) = boundHomeActive()
        m.networkChanged(Self.hotel())
        m.switchProfile(home, by: .user)
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == home)
        m.networkChanged(NetworkContext(ssid: "Other", signatures: [Self.hotel2Sig]))
        #expect(m.activeProfileID == fallback)
    }


    @Test func vpnUpAndDownRestoresHome() {
        let (m, home, _) = boundHomeActive()
        var vpn = m.addProfile(name: "VPN")
        vpn.autoSwitch = true; vpn.activatesWithVPN = true
        m.updateProfile(vpn)
        m.networkChanged(Self.home())
        var tunneled = Self.home(); tunneled.isTunneled = true
        m.networkChanged(tunneled)
        #expect(m.activeProfileID == vpn.id)
        m.networkChanged(Self.home())
        #expect(m.activeProfileID == home)
    }

    @Test func vpnStartedAtHomeDroppedInHotelDoesNotRestoreHome() {
        let (m, _, fallback) = boundHomeActive()
        var vpn = m.addProfile(name: "VPN")
        vpn.autoSwitch = true; vpn.activatesWithVPN = true
        m.updateProfile(vpn)
        m.networkChanged(Self.home())
        var t = Self.home(); t.isTunneled = true
        m.networkChanged(t)
        var th = Self.hotel(); th.isTunneled = true
        m.networkChanged(th)
        #expect(m.activeProfileID == vpn.id)
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == fallback)
        #expect(!ConfigurationGate.trustsProfile(m.engineConfiguration, currentNetwork: Self.homeNet))
    }

    @Test func vpnDropAtLaunchDoesNotRestoreHome() {
        let (m, home, fallback) = boundHomeActive()
        var vpn = m.addProfile(name: "VPN")
        vpn.autoSwitch = true; vpn.activatesWithVPN = true
        m.updateProfile(vpn)
        m.profileBeforeVPN = home
        m.switchProfile(vpn.id)
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == fallback)
    }


    @Test func scheduleBeatsNetworkAtLaunchButNotOnChange() {
        let (m, home, fallback) = boundHomeActive()
        m.scheduledProfileID = home
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == home)
        m.networkChanged(NetworkContext(ssid: "Other", signatures: [Self.hotel2Sig]))
        #expect(m.activeProfileID == fallback)
    }


    @Test func turningAutoSwitchingBackOnConfirmsForTheFilter() {
        let (m, _, fallback) = boundHomeActive()
        m.updateSettings(by: .user) { $0.switchProfilesAutomatically = false }
        m.networkChanged(Self.hotel())
        m.updateSettings(by: .user) { $0.switchProfilesAutomatically = true }
        #expect(m.activeProfileID == fallback)
        #expect(m.engineConfiguration.profileNetwork == Self.hotelNet)
    }


    @Test func unbindingActiveHomeAtHomeGoesToFallback() {
        let (m, home, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        m.unbind(Self.homeSig, from: home)
        #expect(m.activeProfileID == fallback)
    }

    @Test func turningAutoSwitchOffOnActiveHomeGoesToFallback() {
        let (m, home, fallback) = boundHomeActive()
        m.networkChanged(Self.home())
        var p = m.profiles.first { $0.id == home }!
        p.autoSwitch = false
        m.updateProfile(p)
        #expect(m.activeProfileID == fallback)
    }

    @Test func editingRuleGroupsOfInactiveHomeDoesNotSwitch() {
        let (m, home, fallback) = boundHomeActive()
        m.networkChanged(Self.hotel())
        var p = m.profiles.first { $0.id == home }!
        p.enabledGroupIDs = []
        m.updateProfile(p)
        #expect(m.activeProfileID == fallback)
    }

    @Test func boundHomeIgnoresItsWifiNamesAndEthernet() {
        let (m, home, fallback) = boundHomeActive()
        var p = m.profiles.first { $0.id == home }!
        p.wifiNetworks = ["Hotel Guest"]; p.activatesOnEthernet = true
        m.updateProfile(p)
        var c = Self.hotel(); c.isEthernet = true
        m.networkChanged(c)
        #expect(m.activeProfileID == fallback)
    }


    @Test func activeAndFallbackCannotBeDeleted() {
        let (m, home, fallback) = boundHomeActive()
        #expect(!m.deleteProfile(home))
        #expect(!m.deleteProfile(fallback))
    }

    @Test func fallbackScopedToAnotherMacLeavesHomeInAHotel() {
        let (m, _, fallback) = boundHomeActive()
        var f = m.profiles.first { $0.id == fallback }!
        f.machineID = "another-mac"
        m.updateProfile(f)
        m.networkChanged(Self.hotel())
        #expect(m.activeProfileID == fallback)
        #expect(m.engineConfiguration.unknownNetworkProfile?.id == fallback)
    }

    @Test func fallbackScopedToAnotherMacAppliesWhenADataLimitEnds() {
        let (m, _, fallback) = boundHomeActive()
        var f = m.profiles.first { $0.id == fallback }!
        f.machineID = "another-mac"
        m.updateProfile(f)
        var saver = m.addProfile(name: "Saver")
        saver.activatesAtDailyBytes = 1_000
        m.updateProfile(saver)
        m.networkChanged(Self.hotel())
        let noon = Calendar.current.startOfDay(for: Date()).addingTimeInterval(12 * 3_600)
        m.ledger.record(app: T.slack, at: noon, bytesIn: 2_000, bytesOut: 0)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == saver.id)
        m.applySchedules(at: noon.addingTimeInterval(86_400))
        #expect(m.activeProfileID == fallback)
    }


    @Test func firstProfileInListOrderWinsForTheSameNetwork() {
        let m = AppModel.preview
        var a = m.addProfile(name: "A"); a.autoSwitch = true; a.wifiNetworks = ["Net"]; m.updateProfile(a)
        var b = m.addProfile(name: "B"); b.autoSwitch = true; b.wifiNetworks = ["Net"]; m.updateProfile(b)
        m.networkChanged(NetworkContext(ssid: "Net"))
        #expect(m.activeProfileID == a.id)
    }

    @Test func hotspotProfileSwitchesOnExpensiveOnly() {
        let m = AppModel.preview
        let fallback = m.activeProfileID!
        var h = m.addProfile(name: "Hotspot"); h.autoSwitch = true; h.activatesOnHotspot = true; m.updateProfile(h)
        m.networkChanged(NetworkContext(ssid: "Phone", signatures: [Self.hotspotSig]))
        #expect(m.activeProfileID == fallback)
        m.networkChanged(NetworkContext(ssid: "Phone", signatures: [Self.hotspotSig], isExpensive: true))
        #expect(m.activeProfileID == h.id)
        m.networkChanged(NetworkContext(ssid: "Phone", signatures: [Self.hotspotSig]))
        #expect(m.activeProfileID == fallback)
    }


    @Test func theFilterTrustsHomeOnlyOnTheHomeNetwork() {
        let (m, home, _) = boundHomeActive()
        m.networkChanged(Self.home())
        #expect(m.activeProfileID == home)
        let c = m.engineConfiguration
        #expect(ConfigurationGate.trustsProfile(c, currentNetwork: Self.homeNet))
        #expect(!ConfigurationGate.trustsProfile(c, currentNetwork: Self.hotelNet))
        m.networkChanged(Self.hotel())
        #expect(ConfigurationGate.trustsProfile(m.engineConfiguration, currentNetwork: Self.hotelNet))
        #expect(m.engineConfiguration.profile?.id != home)
    }
}
