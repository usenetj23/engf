import Foundation
import Testing
@testable import ENGFUI
@testable import ENGFCore

@Suite("Profile chosen at launch and after an edit") @MainActor struct ProfileLaunchTests {
    static let office = NetworkSignature(subnet: CIDR("10.87.200.0/24")!, gatewayMAC: "00:11:22:33:44:55")!

    func homeActive() -> (AppModel, home: UUID, fallback: UUID) {
        let m = AppModel.preview
        let fallback = m.activeProfileID!
        var home = m.addProfile(name: "Home")
        home.autoSwitch = true
        home.wifiNetworks = ["HomeNet"]
        m.updateProfile(home)
        m.switchProfile(home.id)
        return (m, home.id, fallback)
    }

    @Test func launchingOnAnUnknownNetworkLeavesTheLastProfileForTheFallback() {
        let (m, _, fallback) = homeActive()
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID == fallback)
    }

    @Test func launchingOnTheProfilesOwnNetworkKeepsIt() {
        let (m, home, _) = homeActive()
        m.networkChanged(NetworkContext(ssid: "HomeNet"))
        #expect(m.activeProfileID == home)
    }

    @Test func aProfileChosenByHandDoesNotSurviveALaunchOnAnUnknownNetwork() {
        let m = AppModel.preview
        let fallback = m.activeProfileID!
        let manual = m.addProfile(name: "Manual")
        m.switchProfile(manual.id)
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID == fallback)
    }

    @Test func launchingWithAutomaticSwitchingOffChangesNothing() {
        let (m, home, _) = homeActive()
        m.updateSettings(by: .user) { $0.switchProfilesAutomatically = false }
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID == home)
    }

    @Test func bindingTheCurrentNetworkSwitchesAtOnce() {
        let m = AppModel.preview
        var work = m.addProfile(name: "Work")
        work.autoSwitch = true
        m.updateProfile(work)
        m.networkChanged(NetworkContext(isEthernet: true, signatures: [Self.office]))
        #expect(m.activeProfileID != work.id)
        #expect(m.bindCurrentNetwork(to: work.id))
        #expect(m.activeProfileID == work.id)
        m.unbind(Self.office, from: work.id)
        #expect(m.activeProfileID != work.id)
    }

    @Test func turningOnASwitchingConditionSwitchesAtOnce() {
        let m = AppModel.preview
        var work = m.addProfile(name: "Work")
        work.autoSwitch = true
        m.updateProfile(work)
        m.networkChanged(NetworkContext(isEthernet: true))
        #expect(m.activeProfileID != work.id)
        work.activatesOnEthernet = true
        m.updateProfile(work)
        #expect(m.activeProfileID == work.id)
    }

    @Test func editingAnotherProfileDoesNotUndoAChoiceMadeByHand() {
        let (m, home, fallback) = homeActive()
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID == fallback)
        m.switchProfile(home)
        var other = m.addProfile(name: "Office")
        other.autoSwitch = true
        other.wifiNetworks = ["OfficeNet"]
        m.updateProfile(other)
        #expect(m.activeProfileID == home)
    }

    @Test func aVPNProfileComesFirstAtLaunchAsOnANetworkChange() {
        let (m, _, _) = homeActive()
        var vpn = m.addProfile(name: "VPN")
        vpn.autoSwitch = true
        vpn.activatesWithVPN = true
        m.updateProfile(vpn)
        var tunneled = NetworkContext(ssid: "HomeNet")
        tunneled.isTunneled = true
        m.networkChanged(tunneled)
        #expect(m.activeProfileID == vpn.id)
    }

    @Test func theFilterIsToldTheFallbackAndWhenTheProfileWasChosenForTheNetwork() {
        let (m, home, fallback) = homeActive()
        #expect(m.engineConfiguration.unknownNetworkProfile?.id == fallback)
        #expect(m.engineConfiguration.profileNetwork == nil, "nothing is confirmed before the first report")
        var report = NetworkContext(ssid: "HomeNet")
        report.fingerprint = "en0 192.168.1.1 aa:bb:cc:00:00:01"
        m.networkChanged(report)
        #expect(m.activeProfileID == home)
        #expect(m.engineConfiguration.profileNetwork == report.fingerprint)
        m.updateSettings(by: .user) { $0.switchProfilesAutomatically = false }
        #expect(m.engineConfiguration.unknownNetworkProfile == nil)
    }

    @Test func aBoundProfileIsNotDescribedAsManual() {
        let p = Profile(name: "Work", autoSwitch: true)
        #expect(p.subtitle(boundNetworks: 0) == "Manual only")
        #expect(p.subtitle(boundNetworks: 1).hasPrefix("1 known network"))
    }

    @Test func aBoundProfileSaysAHotspotAndAVPNStillSelectIt() throws {
        var p = Profile(name: "Work", autoSwitch: true)
        p.activatesOnHotspot = true
        p.activatesWithVPN = true
        p.activatesOnEthernet = true
        let text = p.subtitle(boundNetworks: 1)
        #expect(text.contains("Hotspot") && text.contains("With VPN") && !text.contains("Ethernet"))
        let subnet = try #require(CIDR("192.168.1.0/24"))
        let home = try #require(NetworkSignature(subnet: subnet, gatewayMAC: "aa:bb:cc:00:00:01"))
        #expect(p.matches(NetworkContext(isExpensive: true), networks: [home]))
    }
}
