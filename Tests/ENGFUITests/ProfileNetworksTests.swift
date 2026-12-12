import Foundation
import Testing
@testable import ENGFUI
@testable import ENGFCore

@Suite("Profiles bound to a network") @MainActor struct ProfileNetworksTests {
    enum S {
        static func sig(_ subnet: String, _ mac: String) -> NetworkSignature { NetworkSignature(subnet: CIDR(subnet)!, gatewayMAC: mac)! }
        static let homeWiFi = sig("192.168.1.0/24", "3c:84:6a:1:2:3")
        static let homeCable = sig("192.168.1.0/24", "3c:84:6a:1:2:4")
        static let cafe = sig("192.168.1.0/24", "aa:bb:cc:dd:ee:ff")
        static let office = sig("10.22.200.0/24", "00:11:22:33:44:55")
    }
    static let home: Set<NetworkSignature> = [S.homeWiFi, S.homeCable]

    func model() -> (AppModel, home: UUID, fallback: UUID) {
        let m = AppModel.preview
        var home = m.addProfile(name: "Home")
        home.autoSwitch = true
        m.updateProfile(home)
        let fallback = m.activeProfileID!
        m.networkChanged(NetworkContext(signatures: Self.home))
        #expect(m.bindCurrentNetwork(to: home.id))
        return (m, home.id, fallback)
    }

    @Test func aBoundProfileSwitchesOnItsNetworkAndLeavesItOnAnother() {
        let (m, home, fallback) = model()
        m.networkChanged(NetworkContext(signatures: [S.cafe]))
        #expect(m.activeProfileID == fallback)
        m.networkChanged(NetworkContext(signatures: Self.home))
        #expect(m.activeProfileID == home)
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi, S.cafe]))
        #expect(m.activeProfileID == fallback)
    }

    @Test func turningTheFallbackOffHandsItOnAndKeepsExactlyOne() {
        let (m, home, fallback) = model()
        m.releaseFallback(fallback)
        #expect(m.profiles.filter(\.isFallback).map(\.id) == [home])
        m.releaseFallback(fallback)
        #expect(m.profiles.filter(\.isFallback).map(\.id) == [home])
    }

    @Test func aMACThatChangesOnTheSameNetworkDoesNotResetTheSpoofCheck() {
        let (m, _, _) = model()
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi]))
        _ = m.spoofDetector.observe(ip: "192.168.1.254", mac: "3c:84:6a:01:02:03")
        #expect(m.spoofDetector.trackedIPCount == 1)
        m.networkChanged(NetworkContext(signatures: [S.sig("192.168.1.0/24", "aa:bb:cc:dd:ee:ff")]))
        #expect(m.spoofDetector.trackedIPCount == 1)
        m.networkChanged(NetworkContext(signatures: [S.office]))
        #expect(m.spoofDetector.trackedIPCount == 0)
    }

    @Test func anUnresolvedNetworkKeepsABoundProfileFromSwitchingOn() {
        let (m, home, fallback) = model()
        let attacker = CIDR("172.20.10.0/28")!
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi], subnets: [S.homeWiFi.subnet, attacker]))
        #expect(m.activeProfileID == fallback && m.activeProfileID != home)
    }

    @Test func aFlappingLookupDoesNotOverrideAManualChoiceWhenNothingIsBound() {
        let m = AppModel.preview
        let manual = m.addProfile(name: "Manual")
        m.networkChanged(NetworkContext(ssid: "Home", signatures: [S.homeWiFi], subnets: [S.homeWiFi.subnet]))
        m.switchProfile(manual.id)
        m.networkChanged(NetworkContext(ssid: "Home", signatures: [], subnets: [S.homeWiFi.subnet]))
        m.networkChanged(NetworkContext(ssid: "Home", signatures: [S.homeWiFi], subnets: [S.homeWiFi.subnet]))
        #expect(m.activeProfileID == manual.id)
    }

    @Test func anIncompleteLookupOnTheSameNetworkDoesNotResetTheSpoofCheck() {
        let (m, _, _) = model()
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi], subnets: [S.homeWiFi.subnet]))
        _ = m.spoofDetector.observe(ip: "192.168.1.254", mac: "3c:84:6a:01:02:03")
        m.networkChanged(NetworkContext(signatures: [], subnets: [S.homeWiFi.subnet]))
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi], subnets: [S.homeWiFi.subnet]))
        #expect(m.spoofDetector.trackedIPCount == 1)
    }

    @Test func aRelaunchOnAnotherNetworkLeavesABoundProfile() {
        let (m, home, fallback) = model()
        m.switchProfile(home)
        m.networkReported = false
        m.networkChanged(NetworkContext(signatures: [S.cafe]))
        #expect(m.activeProfileID == fallback)
    }

    @Test func aRelaunchOnTheBoundNetworkKeepsIt() {
        let (m, home, _) = model()
        m.switchProfile(home)
        m.networkReported = false
        m.networkChanged(NetworkContext(signatures: Self.home))
        #expect(m.activeProfileID == home)
    }

    @Test func aNetworkBelongsToOneProfile() {
        let (m, home, _) = model()
        let office = m.addProfile(name: "Office")
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi]))
        #expect(m.bindCurrentNetwork(to: office.id))
        #expect(m.networks(of: office.id) == [S.homeWiFi] && m.networks(of: home) == [S.homeCable])
    }

    @Test func thereIsNothingToBindWithoutACompleteNetwork() {
        let m = AppModel.preview
        let p = m.addProfile(name: "Home")
        m.networkChanged(NetworkContext(ssid: "Home"))
        #expect(!m.bindCurrentNetwork(to: p.id) && m.networks(of: p.id).isEmpty)
    }

    @Test func unbindingAndDeletingAProfileForgetTheNetworks() {
        let (m, home, _) = model()
        m.unbind(S.homeWiFi, from: home)
        #expect(m.networks(of: home) == [S.homeCable])
        let other = m.addProfile(name: "Other")
        m.networkChanged(NetworkContext(signatures: [S.office]))
        m.bindCurrentNetwork(to: other.id)
        m.switchProfile(m.profiles.first { $0.isFallback }!.id)
        #expect(m.deleteProfile(other.id) && m.networks(of: other.id).isEmpty)
    }

    @Test func theNetworksAreNotPartOfTheBackupOrTheProfile() throws {
        #expect(!SettingsBackup.keys.contains(StoreKey.profileNetworks))
        let (m, home, _) = model()
        let json = String(decoding: try JSONEncoder().encode(m.profiles.first { $0.id == home }!), as: UTF8.self)
        #expect(!json.contains("3C:84:6A") && !json.contains("192.168.1.0"))
    }

    @Test func theBindingsSurviveARestart() async throws {
        let store = try Store(location: .memory)
        let first = AppModel(store: store)
        first.watchesNetwork = false; first.loginItem = NoLoginItem()
        await first.start()
        let profile = first.addProfile(name: "Home")
        first.networkChanged(NetworkContext(signatures: Self.home))
        #expect(first.bindCurrentNetwork(to: profile.id))
        await first.flushPersistence(); await first.stop()

        let again = AppModel(store: store)
        again.watchesNetwork = false; again.loginItem = NoLoginItem()
        await again.start()
        #expect(again.networks(of: profile.id) == Self.home)
        await again.stop()
    }

    @Test func theFallbackAndAnIncompleteNetworkCannotBeBound() {
        let (m, home, fallback) = model()
        #expect(m.canBindCurrentNetwork(to: home))
        #expect(!m.canBindCurrentNetwork(to: fallback) && !m.bindCurrentNetwork(to: fallback))
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi], subnets: [S.homeWiFi.subnet, CIDR("172.20.10.0/28")!]))
        #expect(!m.canBindCurrentNetwork(to: home))
        m.networkChanged(NetworkContext(signatures: [S.homeWiFi], subnets: [S.homeWiFi.subnet]))
        m.signatureLookupPending = true
        #expect(!m.canBindCurrentNetwork(to: home))
    }

    func waitForOffer(_ m: AppModel) async -> Bool {
        for _ in 0..<50 { if m.networkFallbackOfferPending { return true }; try? await Task.sleep(for: .milliseconds(20)) }
        return false
    }

    @Test func bindingWhileTheFallbackTrustsTheLANOffersAStricterOneOnce() async throws {
        let m = AppModel.preview
        let fallback = m.profiles.first { $0.isFallback }!
        #expect(m.fallbackIsLax)
        var home = m.addProfile(name: "Home"); home.autoSwitch = true; m.updateProfile(home)
        m.networkChanged(NetworkContext(signatures: Self.home))
        #expect(m.bindCurrentNetwork(to: home.id))
        #expect(await waitForOffer(m))
        m.answerFallbackOffer(makeStricter: true)
        let strict = m.profiles.first { $0.id == fallback.id }!
        #expect(strict.trustsLocalNetwork == false && strict.incomingDefault == .deny && !m.networkFallbackOfferPending)
        #expect(!m.fallbackIsLax)
        var lax = strict; lax.trustsLocalNetwork = true; m.updateProfile(lax)
        let other = m.addProfile(name: "Office"); m.networkChanged(NetworkContext(signatures: [S.office]))
        #expect(m.bindCurrentNetwork(to: other.id))
        #expect(!(await waitForOffer(m)))
    }

    @Test func decliningTheOfferChangesNothing() async throws {
        let m = AppModel.preview
        var home = m.addProfile(name: "Home"); home.autoSwitch = true; m.updateProfile(home)
        m.networkChanged(NetworkContext(signatures: Self.home))
        m.bindCurrentNetwork(to: home.id)
        #expect(await waitForOffer(m))
        let before = m.profiles.first { $0.isFallback }!
        m.answerFallbackOffer(makeStricter: false)
        #expect(m.profiles.first { $0.isFallback }! == before)
    }

    @Test func aProfileNameOnAnotherRouterRaisesOneAlertAndDoesNotSwitch() {
        let m = AppModel.preview
        var home = m.addProfile(name: "Home"); home.autoSwitch = true; home.wifiNetworks = ["Home"]; m.updateProfile(home)
        m.networkChanged(NetworkContext(ssid: "Home", signatures: Self.home))
        m.bindCurrentNetwork(to: home.id)
        let fallback = m.profiles.first { $0.isFallback }!.id
        let twin = NetworkContext(ssid: "Home", signatures: [S.cafe], subnets: [S.cafe.subnet])
        m.networkChanged(twin)
        m.networkChanged(twin)
        #expect(m.activeProfileID == fallback)
        let alerts = m.stickyAlerts.values.filter { $0.entity == "Home (router)" }
        #expect(alerts.count == 1 && alerts.first?.kind == .wifiTwin)
    }

    @Test func aBoundNetworkIsReadableInAList() {
        #expect(S.homeWiFi.title == "192.168.1.0/24, router 3C84")
    }
}
