import Foundation
import Testing
@testable import ENGFCore

@Suite("Profile for an unconfirmed network") struct UnknownNetworkProfileTests {
    let home = Profile(name: "Home", mode: .silentAllow)
    let fallback = Profile(name: "Untrusted", mode: .silentDeny, isFallback: true)
    let noVPN = Profile(name: "No VPN", mode: .alert)
    let homeNet = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: "aa:bb:cc:00:00:01")])

    func configuration(chosenFor network: String?) -> FilterConfiguration {
        var c = FilterConfiguration(profile: home, mode: home.mode)
        c.unknownNetworkProfile = fallback
        c.profileNetwork = network
        return c
    }

    @Test func aProfileIsTrustedOnlyOnTheNetworkItWasChosenFor() {
        #expect(ConfigurationGate.trustsProfile(configuration(chosenFor: homeNet), currentNetwork: homeNet))
        #expect(!ConfigurationGate.trustsProfile(configuration(chosenFor: nil), currentNetwork: homeNet))
        #expect(!ConfigurationGate.trustsProfile(configuration(chosenFor: nil), currentNetwork: ""))
    }

    @Test func anotherWiFiOnTheSameInterfaceAndAddressIsAnotherNetwork() {
        let hotel = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: "02:11:22:33:44:55")])
        #expect(hotel != homeNet)
        #expect(!ConfigurationGate.trustsProfile(configuration(chosenFor: homeNet), currentNetwork: hotel))
        let unresolved = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: nil)])
        #expect(!ConfigurationGate.trustsProfile(configuration(chosenFor: homeNet), currentNetwork: unresolved))
    }

    @Test func theFingerprintIgnoresOrderAndCaseOfTheHardwareAddress() {
        let a = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: "AA:BB:CC:00:00:01"),
                                                  .init(interface: "en5", address: "10.0.0.1", mac: "aa:bb:cc:00:00:02")])
        let b = NetworkFingerprint.make(routers: [.init(interface: "en5", address: "10.0.0.1", mac: "aa:bb:cc:00:00:02"),
                                                  .init(interface: "en0", address: "192.168.1.1", mac: "aa:bb:cc:00:00:01")])
        #expect(a == b)
    }

    @Test func aVPNServiceWithARouterLeavesTheFingerprintAlone() {
        let withVPN = NetworkFingerprint.make(routers: [.init(interface: "en0", address: "192.168.1.1", mac: "aa:bb:cc:00:00:01"),
                                                        .init(interface: "ppp0", address: "10.8.0.1", mac: nil),
                                                        .init(interface: "ipsec0", address: "10.9.0.1", mac: nil),
                                                        .init(interface: "utun4", address: "10.10.0.1", mac: nil)])
        #expect(withVPN == homeNet)
    }

    @Test func withoutAutomaticSwitchingNothingChanges() {
        var c = configuration(chosenFor: nil)
        c.unknownNetworkProfile = nil
        #expect(ConfigurationGate.trustsProfile(c, currentNetwork: homeNet))
    }

    @Test func anUntrustedNetworkGetsTheFallbackUnlessTheNoVPNProfileApplies() {
        let c = configuration(chosenFor: nil)
        let untrusted = c.inForce(vpnCarriesTraffic: true, trustingProfile: false)
        #expect(untrusted.profile?.id == fallback.id && untrusted.mode == .silentDeny)
        #expect(c.inForce(vpnCarriesTraffic: true, trustingProfile: true).profile?.id == home.id)
        var withNoVPN = c
        withNoVPN.noVPNProfile = noVPN
        #expect(withNoVPN.inForce(vpnCarriesTraffic: false, trustingProfile: false).profile?.id == noVPN.id)
        #expect(withNoVPN.inForce(vpnCarriesTraffic: true, trustingProfile: false).profile?.id == fallback.id)
    }

    @Test func theGateBuildsTheFallbackWhenNotTrusted() throws {
        var c = configuration(chosenFor: nil)
        c.rules = []
        let prepared = try ConfigurationGate.prepare(c, trustingVPN: true, activeKinds: nil, trustingProfile: false, replacing: nil,
                                                     inspectionInForce: InspectionSettings(), validating: false).get()
        #expect(prepared.engine.configuration.profile?.id == fallback.id)
    }

    @Test func theNewFieldsSurviveSavingAndOldCopiesHaveNone() throws {
        let c = configuration(chosenFor: homeNet)
        let back = try JSONDecoder().decode(FilterConfiguration.self, from: JSONEncoder().encode(c))
        #expect(back.unknownNetworkProfile?.id == fallback.id && back.profileNetwork == homeNet)
        let old = try JSONDecoder().decode(FilterConfiguration.self, from: JSONEncoder().encode(FilterConfiguration()))
        #expect(old.unknownNetworkProfile == nil && old.profileNetwork == nil)
    }
}
