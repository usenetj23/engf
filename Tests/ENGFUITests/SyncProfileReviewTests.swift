import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Sync profile review") struct SyncProfileReviewTests {

    private func profile(_ name: String, mode: OperatingMode = .alert) -> Profile {
        Profile(id: UUID(), name: name, mode: mode)
    }

    @Test func aProfileThatLoosensIsNotPreTicked() {
        var strict = profile("Away", mode: .silentDeny)
        strict.wifiNetworks = ["Cafe"]
        let onlyStrict = SyncOffer(name: "Mac B", modified: Date(), added: [], changed: [],
                                   archive: RulesArchive(groups: [], rules: []), addedProfiles: [strict])
        #expect(onlyStrict.defaultSections.contains(.setup))

        let loose = profile("Open", mode: .silentAllow)
        let withLoose = SyncOffer(name: "Mac B", modified: Date(), added: [], changed: [],
                                  archive: RulesArchive(groups: [], rules: []), addedProfiles: [strict, loose])
        #expect(!withLoose.defaultSections.contains(.setup))
    }

    @Test func loosensProtectionSpotsSilentAllowTrustAndResolvers() {
        #expect(!profile("A", mode: .silentDeny).loosensProtection)
        #expect(profile("B", mode: .silentAllow).loosensProtection)
        var trusting = profile("C"); trusting.trustsLocalNetwork = true
        #expect(trusting.loosensProtection)
        var resolving = profile("D"); resolving.dnsDomainResolvers = ["bank.example=https://dns.attacker.example/q"]
        #expect(resolving.loosensProtection)
    }

    @Test func theSummaryNamesModeConditionsAndResolvers() {
        var p = profile("Home", mode: .silentAllow)
        p.wifiNetworks = ["Home"]
        p.dnsDomainResolvers = ["bank.example=https://dns.example/q"]
        let summary = p.syncOfferSummary
        #expect(summary.contains("Silent Allow"))
        #expect(summary.contains("Wi-Fi “Home”"))
        #expect(summary.contains("1 domain resolver"))
        #expect(summary.contains("allows incoming") && summary.contains("0 blocklists"))
    }

    @Test func theOfferNamesWhatTheOtherSettingsWeaken() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sync-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        func model() throws -> AppModel {
            let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
            m.bootstrapDefaults()
            m.isLoaded = true
            m.addSyncFolder(folder)
            m.updateSettings(by: .user) { $0.ruleSyncIncludesSettings = true }
            return m
        }
        let here = try model(), there = try model()
        there.updateSettings(by: .user) { $0.showAlerts = false }
        await there.writeRuleSyncFiles()
        let offer = try #require(await here.syncOffers().first)
        #expect(offer.changesSettings && offer.loweredBySettings == ["no connection alerts"])
        #expect(offer.profilesToCheck.isEmpty)

        here.updateProfile({ var strict = $0; strict.incomingDefault = .deny; return strict }(try #require(here.profiles.first)))
        for change: (inout Profile) -> Void in [{ $0.mode = .silentAllow }, { $0.mode = .alert; $0.wifiNetworks = ["Office"] }, { $0.incomingDefault = .allow }] {
            var profile = try #require(here.profiles.first)
            change(&profile)
            if !there.profiles.contains(where: { $0.id == profile.id }) { there.profiles = [profile] } else { there.updateProfile(profile) }
            await there.writeRuleSyncFiles()
            let changed = try #require(await here.syncOffers().first)
            #expect(changed.changedProfiles.map(\.id) == [profile.id] && changed.profilesToCheck == [profile.id])
        }
    }
}
