import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Backup with keys in the model") struct KeyedBackupModelTests {
    @Test func backupCarriesServiceAndFeedKeys() async throws {
        let m = AppModel.preview
        m.updateSettings { $0.shodanAPIKey = "shodan-key" }
        let feed = Blocklist(name: "Feed", source: .imported(path: "/nonexistent/feed.txt"), entries: [], updatedAt: Date())
        m.blocklists.append(feed)
        await m.flushPersistence()
        m.persist(.blocklist(feed, withEntries: true))
        await m.flushPersistence()
        let list = feed.id
        try m.feedCredentials.setAPIKey("feed-key", for: list)
        let data = try await m.keyedBackupData(password: "correct horse battery")
        let keyed = try KeyedBackupFile.open(data, password: "correct horse battery")
        #expect(keyed.backup.settings.shodanAPIKey == "shodan-key")
        #expect(keyed.feedKeys[list] == "feed-key")
    }

    @Test func fullRestoreTakesAllSettingsAndSkipsTheAssistant() async throws {
        let source = AppModel.preview
        source.updateSettings { $0.dnsProtectionEnabled = true; $0.lockAfterMinutes = 7; $0.hasCompletedOnboarding = true }
        await source.flushPersistence()
        let keyed = try KeyedBackupFile.open(try await source.keyedBackupData(password: "correct horse battery"), password: "correct horse battery")

        let store = try Store(location: .memory)
        try await store.saveAppSettings(AppSettings())
        try await store.restore(keyed.backup, takingEverything: true)
        let restored = try await store.loadAppSettings()
        #expect(restored.dnsProtectionEnabled && restored.lockAfterMinutes == 7 && restored.hasCompletedOnboarding)

        let plain = try Store(location: .memory)
        try await plain.restore(keyed.backup)
        let kept = try await plain.loadAppSettings()
        #expect(!kept.dnsProtectionEnabled && kept.hasCompletedOnboarding)
    }

    private func keyed(feedKey: String, aiKey: String) -> (KeyedBackup, list: UUID, ai: UUID) {
        let list = Blocklist(name: "Feed", source: .imported(path: "/nonexistent/feed.txt"), entries: [], updatedAt: Date())
        let provider = AIProvider.allCases.first { $0.needsKey }!
        var backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [], blocklists: [list], settings: AppSettings(), values: [:])
        backup.settings.shodanAPIKey = "shodan-key"
        let ai = AppModel.keyID(provider)
        return (KeyedBackup(backup: backup, feedKeys: [list.id: feedKey], aiKeys: [ai: aiKey]), list.id, ai)
    }

    @Test func restoringEverythingPutsTheKeysInTheKeychainAndClosesTheModel() async throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let (file, list, ai) = keyed(feedKey: "feed-key", aiKey: "ai-key")
        let refused = try await m.restoreKeyedBackup(file, takingEverything: true)
        #expect(refused.isEmpty && m.persistenceClosed)
        #expect(m.feedCredentials.apiKey(for: list) == "feed-key" && m.aiCredentials.apiKey(for: ai) == "ai-key")
    }

    @Test func keysTheKeychainRefusesAreNamedAndTheRestoreStillHappens() async throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.feedCredentials = RefusingKeychain()
        let (file, _, _) = keyed(feedKey: "feed-key", aiKey: "ai-key")
        let refused = try await m.restoreKeyedBackup(file, takingEverything: true)
        #expect(refused == ["Feed"] && m.persistenceClosed)
    }

    @Test func aLockedModelRestoresNothing() async throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        let (file, list, _) = keyed(feedKey: "feed-key", aiKey: "ai-key")
        #expect(try await m.restoreKeyedBackup(file, takingEverything: true).isEmpty)
        #expect(!m.persistenceClosed && m.feedCredentials.apiKey(for: list) == nil && m.lastError != nil)
    }
}

private struct RefusingKeychain: FeedCredentialStore {
    struct Refused: Error {}
    func apiKey(for listID: UUID) -> String? { nil }
    func setAPIKey(_ key: String, for listID: UUID) throws { throw Refused() }
    func removeAPIKey(for listID: UUID) {}
}
