import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Profile screen logic") struct ProfileScreenLogicTests {
    @Test func subtitleCountsProfilesAndSaysWhetherTheySwitch() {
        #expect(ProfileListing.subtitle(count: 1, switchesAutomatically: true) == "1 profile, switching automatically by network")
        #expect(ProfileListing.subtitle(count: 3, switchesAutomatically: false) == "3 profiles, automatic switching is off")
    }

    @Test func newNamesAreNumberedFromTwo() {
        #expect(ProfileListing.freshName(for: .standard, taken: ["Default"]) == "New Profile")
        #expect(ProfileListing.freshName(for: .standard, taken: ["New Profile", "New Profile 2"]) == "New Profile 3")
        #expect(ProfileListing.freshName(for: .publicWiFi, taken: ["Public Wi-Fi"]) == "Public Wi-Fi 2")
    }

    @Test func theNextProfileIsSelectedAfterDeleting() {
        let ids = [UUID(), UUID(), UUID()]
        #expect(ProfileListing.neighbour(of: ids[0], in: ids) == ids[1])
        #expect(ProfileListing.neighbour(of: ids[2], in: ids) == ids[1])
        #expect(ProfileListing.neighbour(of: ids[0], in: [ids[0]]) == nil)
        #expect(ProfileListing.neighbour(of: UUID(), in: ids) == nil)
    }

    @Test func aDraftCommitsOnlyARealChange() {
        #expect(CommittedTextField.commitment(of: "  Office ", stored: "Home", allowsEmpty: false) == "Office")
        #expect(CommittedTextField.commitment(of: " Home ", stored: "Home", allowsEmpty: false) == nil)
        #expect(CommittedTextField.commitment(of: "   ", stored: "Home", allowsEmpty: false) == nil)
        #expect(CommittedTextField.commitment(of: "   ", stored: "Home", allowsEmpty: true) == "")
    }

    @Test func currentNetworkNamesWiFiAndCable() {
        #expect(ProfileSwitching.currentNetwork(NetworkContext()) == "No network detected")
        #expect(ProfileSwitching.currentNetwork(NetworkContext(isEthernet: true)) == "Ethernet")
        #expect(ProfileSwitching.currentNetwork(NetworkContext(ssid: "Cafe")) == "Wi-Fi “Cafe”")
        #expect(ProfileSwitching.currentNetwork(NetworkContext(ssid: "Cafe", isEthernet: true)) == "Ethernet and Wi-Fi “Cafe”")
    }

    @Test func switchingHelpAddsWhatStopsIt() {
        let plain = ProfileSwitching.help(isBound: false, switchesAutomatically: true)
        #expect(plain == "When the Mac joins one of these networks, eNGF makes this profile active.")
        let both = ProfileSwitching.help(isBound: true, switchesAutomatically: false)
        #expect(both.hasPrefix(plain + " This profile recognises its networks by their router") && both.hasSuffix("so these networks are not used."))
    }

    @Test func ruleGroupDetailSaysWhenItIsOff() {
        #expect(ProfileRuleGroupsSection.detail(rules: 1, isEnabled: true) == "1 rule")
        #expect(ProfileRuleGroupsSection.detail(rules: 0, isEnabled: false) == "0 rules, turned off in Rules")
    }

    @Test func editingAProfileChangesOnlyThatOne() {
        let m = AppModel.preview
        let office = m.addProfile(name: "Office", preset: .standard)
        m.editProfile(office.id) { $0.wifiNetworks.append("Office WiFi") }
        m.editProfile(UUID()) { $0.name = "Nobody" }
        #expect(m.profiles.first { $0.id == office.id }?.wifiNetworks == ["Office WiFi"])
        #expect(m.profiles.contains { $0.name == "Default" } && !m.profiles.contains { $0.name == "Nobody" })
    }

    @Test func iconsAreFoundByTheirSymbol() {
        #expect(ProfileAppearance.option(for: "house.fill")?.title == "Home")
        #expect(ProfileAppearance.option(for: "no.such.symbol") == nil)
        #expect(ProfileAppearance.options.count == 30 && ProfileAppearance.options.last?.title == "Out and about")
    }
}
