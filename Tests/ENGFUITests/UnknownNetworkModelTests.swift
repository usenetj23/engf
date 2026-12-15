import Foundation
import Testing
@testable import ENGFUI
@testable import ENGFCore

@Suite("Asking about an unknown network and listing the known ones") @MainActor struct UnknownNetworkModelTests {
    private func sig(_ subnet: String, _ mac: String) -> NetworkSignature { NetworkSignature(subnet: CIDR(subnet)!, gatewayMAC: mac)! }
    private var home: NetworkSignature { sig("192.168.1.0/24", "3c:84:6a:01:02:03") }
    private var cafe: NetworkSignature { sig("172.20.10.0/24", "aa:bb:cc:dd:ee:ff") }

    private func model(asking: Bool = true) -> (AppModel, home: Profile) {
        let m = AppModel.preview
        var profile = m.addProfile(name: "Home")
        profile.autoSwitch = true
        m.updateProfile(profile)
        m.networkChanged(NetworkContext(signatures: [home]))
        #expect(m.bindCurrentNetwork(to: profile.id))
        m.updateSettings { $0.askOnUnknownNetwork = asking }
        return (m, profile)
    }

    @Test func joiningAnUnknownNetworkRaisesTheQuestion() {
        let (m, _) = model()
        m.networkChanged(NetworkContext(ssid: "Cafe", signatures: [cafe]))
        #expect(m.unknownNetworkQuestion?.signatures == [cafe] && m.unknownNetworkQuestion?.name == "Cafe")
    }

    @Test func aKnownNetworkAsksNothing() {
        let (m, _) = model()
        m.networkChanged(NetworkContext(signatures: [cafe]))
        m.answerUnknownNetwork(nil)
        m.networkChanged(NetworkContext(signatures: [home]))
        #expect(m.unknownNetworkQuestion == nil)
    }

    @Test func theQuestionIsOffByDefaultAndOffWithAutomaticSwitching() {
        let (off, _) = model(asking: false)
        off.networkChanged(NetworkContext(signatures: [cafe]))
        #expect(off.unknownNetworkQuestion == nil)
        let (manual, _) = model()
        manual.updateSettings { $0.switchProfilesAutomatically = false }
        manual.networkChanged(NetworkContext(signatures: [cafe]))
        #expect(manual.unknownNetworkQuestion == nil)
    }

    @Test func choosingAProfileBindsTheNetworkAndSwitches() {
        let (m, home) = model()
        m.networkChanged(NetworkContext(signatures: [cafe]))
        m.answerUnknownNetwork(home.id)
        #expect(m.unknownNetworkQuestion == nil)
        #expect(m.networks(of: home.id).contains(cafe))
        #expect(m.activeProfileID == home.id)
    }

    @Test func notNowKeepsTheNetworkUnboundAndDoesNotAskAgainThisSession() {
        let (m, profile) = model()
        m.networkChanged(NetworkContext(signatures: [cafe]))
        m.answerUnknownNetwork(nil)
        #expect(!m.networks(of: profile.id).contains(cafe))
        m.networkChanged(NetworkContext(signatures: [home]))
        m.networkChanged(NetworkContext(signatures: [cafe]))
        #expect(m.unknownNetworkQuestion == nil)
    }

    @Test func theKnownNetworksListNamesTheirProfiles() {
        let (m, home) = model()
        let known = m.knownNetworks
        #expect(known.map(\.signature) == [self.home] && known.first?.profileName == "Home" && known.first?.isCurrent == true)
        m.networkChanged(NetworkContext(signatures: [cafe]))
        #expect(m.knownNetworks.first?.isCurrent == false)
        m.forgetNetwork(self.home)
        #expect(m.knownNetworks.isEmpty && m.networks(of: home.id).isEmpty)
    }
}

@Suite("The encryption setting reaches the filter") @MainActor struct EncryptSettingModelTests {
    @Test func theSettingIsPartOfTheConfigurationSent() {
        let m = AppModel.preview
        #expect(m.engineConfiguration.encryptsSavedCopy)
        m.updateSettings { $0.encryptSavedConfiguration = false }
        #expect(!m.engineConfiguration.encryptsSavedCopy)
    }
}

@Suite("Profile DNS exceptions") @MainActor struct ProfileDNSResolverModelTests {
    @Test func theActiveProfilesLinesGoToTheProxyAndOthersDoNot() {
        let m = AppModel.preview
        var office = m.addProfile(name: "Office")
        office.dnsDomainResolvers = ["corp.example 10.0.0.53"]
        m.updateProfile(office)
        #expect(m.dnsProxySettingsForTesting.domainResolvers == nil)
        m.switchProfile(office.id)
        #expect(m.dnsProxySettingsForTesting.domainResolvers == ["corp.example 10.0.0.53"])
    }

    @Test func linesAreTrimmedAndEmptyOnesDropped() {
        #expect(ProfileDNSSection.lines("  a.example 1.1.1.1 \n\n b.example 9.9.9.9\n") == ["a.example 1.1.1.1", "b.example 9.9.9.9"])
    }
}
