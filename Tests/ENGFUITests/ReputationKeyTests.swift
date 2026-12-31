import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

private struct RefusingStore: FeedCredentialStore {
    func apiKey(for listID: UUID) -> String? { nil }
    func setAPIKey(_ key: String, for listID: UUID) throws { throw CocoaError(.fileWriteNoPermission) }
    func removeAPIKey(for listID: UUID) {}
}

@MainActor
@Suite("Reputation keys") struct ReputationKeyTests {
    private let backup = ThreatIntelAccount(provider: .virustotal, apiKey: "backup-key")

    private func model(_ store: Store, keys: any FeedCredentialStore) -> AppModel {
        let m = AppModel(store: store, evaluator: CachedRuleEvaluator())
        m.intelCredentials = keys
        return m
    }

    private func enter(_ m: AppModel) {
        m.updateSettings(by: .user) {
            $0.threatIntelProvider = .abuseipdb; $0.threatIntelAPIKey = "main-key"
            $0.shodanAPIKey = "shodan-key"; $0.censysToken = "censys-key"; $0.urlscanAPIKey = "urlscan-key"; $0.openHashToken = "openhash-key"; $0.webhookURL = "https://hooks.example/webhook-key"; $0.threatIntelBackups = [backup]
        }
    }

    private func waitUntil(_ isTrue: () -> Bool) async throws {
        for _ in 0..<500 where !isTrue() { try await Task.sleep(for: .milliseconds(10)) }
        #expect(isTrue())
    }

    private func saved(_ store: Store) async throws -> String { try await store.setting(StoreKey.appSettings) ?? "" }

    @Test func keysGoToTheKeychainAndNotTheDatabase() async throws {
        let store = try Store(location: .memory), keys = InMemoryFeedCredentialStore()
        let m = model(store, keys: keys)
        enter(m)
        await m.flushPersistence()
        let text = try await saved(store)
        #expect(["main-key", "shodan-key", "censys-key", "urlscan-key", "openhash-key", "webhook-key", "backup-key"].allSatisfy { !text.contains($0) })
        #expect(keys.apiKey(for: ThreatIntelAccount.primaryID) == "main-key" && keys.apiKey(for: backup.id) == "backup-key")
        let again = model(store, keys: keys)
        await again.load()
        #expect(again.settings.threatIntelAPIKey == "main-key" && again.settings.shodanAPIKey == "shodan-key"
                && again.settings.censysToken == "censys-key" && again.settings.urlscanAPIKey == "urlscan-key" && again.settings.openHashToken == "openhash-key" && again.settings.webhookURL == "https://hooks.example/webhook-key"
                && again.settings.threatIntelBackups.first?.apiKey == "backup-key")
    }

    @Test func keysAlreadyInTheDatabaseAreMovedOnLoad() async throws {
        let store = try Store(location: .memory), keys = InMemoryFeedCredentialStore()
        var old = AppSettings()
        old.threatIntelProvider = .abuseipdb
        old.threatIntelAPIKey = "old-key"
        try await store.saveAppSettings(old)
        let m = model(store, keys: keys)
        await m.load()
        await m.flushPersistence()
        #expect(m.settings.threatIntelAPIKey == "old-key" && keys.apiKey(for: ThreatIntelAccount.primaryID) == "old-key")
        #expect(try await !saved(store).contains("old-key"))
    }

    @Test func movedKeysAreGoneFromTheFileToo() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("keys-\(UUID().uuidString).sqlite")
        defer { for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: url.path + suffix) } }
        let store = try Store(location: .file(url))
        var old = AppSettings()
        old.shodanAPIKey = "traceable-old-key"
        old.webhookURL = "https://hooks.example/traceable-old-key"
        try await store.saveAppSettings(old)
        let m = model(store, keys: InMemoryFeedCredentialStore())
        await m.load()
        #expect(m.settings.webhookURL == "https://hooks.example/traceable-old-key")
        try await waitUntil { !m.isKeysCleanupDue }
        await m.flushPersistence()
        #expect(try await store.setting(StoreKey.keysCleanup) == "")
        for suffix in ["", "-wal"] {
            let data = FileManager.default.contents(atPath: url.path + suffix) ?? Data()
            #expect(data.range(of: Data("traceable-old-key".utf8)) == nil)
        }
    }

    @Test func aKeyTheKeychainRefusesStaysWhereItWas() async throws {
        let store = try Store(location: .memory)
        let m = model(store, keys: RefusingStore())
        m.updateSettings(by: .user) { $0.threatIntelAPIKey = "only-copy" }
        await m.flushPersistence()
        #expect(try await saved(store).contains("only-copy"))
    }

    @Test func aRefusedAddressIsMovedAtTheNextStart() async throws {
        let store = try Store(location: .memory), keys = InMemoryFeedCredentialStore()
        var old = AppSettings()
        old.webhookURL = "https://hooks.example/only-copy"
        try await store.saveAppSettings(old)
        let refused = model(store, keys: RefusingStore())
        await refused.load()
        await refused.flushPersistence()
        #expect(try await saved(store).contains("only-copy") && refused.settings.webhookURL == old.webhookURL && !refused.isKeysCleanupDue)
        #expect(try await store.setting(StoreKey.keysCleanup) == nil)
        refused.intelCredentials = keys
        refused.updateSettings(by: .user) { $0.showAlerts.toggle() }
        #expect(refused.isKeysCleanupDue && keys.apiKey(for: AppSettings.webhookSecretID) == old.webhookURL)
        await refused.flushPersistence()
        #expect(try await !saved(store).contains("only-copy"))
        #expect(try await store.setting(StoreKey.keysCleanup) == "1")
        let next = model(store, keys: keys)
        await next.load()
        #expect(next.settings.webhookURL == old.webhookURL)
        try await waitUntil { !next.isKeysCleanupDue }
        await next.flushPersistence()
        #expect(try await store.setting(StoreKey.keysCleanup) == "")
    }

    @Test func removingAKeyRemovesTheItem() throws {
        let keys = InMemoryFeedCredentialStore()
        let m = model(try Store(location: .memory), keys: keys)
        enter(m)
        m.updateSettings(by: .user) { $0.shodanAPIKey = ""; $0.threatIntelBackups = [] }
        #expect(keys.apiKey(for: AppSettings.shodanSecretID) == nil && keys.apiKey(for: backup.id) == nil)
        #expect(keys.apiKey(for: ThreatIntelAccount.primaryID) == "main-key")
    }

    @Test(arguments: [ThreatIntelProvider.none, .virustotal])
    func switchingTheMainProviderAwayAndBackKeepsItsKeyAndCount(_ between: ThreatIntelProvider) async throws {
        let store = try Store(location: .memory), keys = InMemoryFeedCredentialStore()
        let now = Date(timeIntervalSince1970: 20_000 * 86_400 + 3_600)
        let m = model(store, keys: keys)
        m.clock = { now }
        enter(m)
        for _ in 0..<597 { m.threatIntelCache.spend(.abuseipdb, apiKey: "main-key", now: now) }
        m.chooseThreatProvider(between)
        await m.flushPersistence()
        #expect(keys.apiKey(for: AppSettings.parkedSecretID("abuseipdb")) == "main-key")
        #expect(try await !saved(store).contains("main-key"))
        if between == .none {
            #expect(m.settings.threatIntelAccounts.isEmpty && m.activeThreatAccount() == nil)
        } else {
            #expect(m.settings.threatIntelAPIKey == "backup-key", "the backup of the same provider lends its key")
        }
        m.chooseThreatProvider(.abuseipdb)
        #expect(m.settings.threatIntelAPIKey == "main-key" && m.abuseIPDBChecksToday == 597)
        #expect(m.activeThreatAccount()?.provider == .abuseipdb)
        await m.flushPersistence()
        #expect(keys.apiKey(for: ThreatIntelAccount.primaryID) == "main-key" && keys.apiKey(for: backup.id) == "backup-key")
        let again = model(store, keys: keys)
        await again.load()
        #expect(again.settings.threatIntelAPIKey == "main-key" && again.settings.threatIntelBackups.first?.apiKey == "backup-key")
    }

    @Test func aParkedKeySurvivesARelaunchWhileNoneIsChosen() async throws {
        let store = try Store(location: .memory), keys = InMemoryFeedCredentialStore()
        let m = model(store, keys: keys)
        enter(m)
        m.chooseThreatProvider(.none)
        await m.flushPersistence()
        let again = model(store, keys: keys)
        await again.load()
        #expect(again.settings.threatIntelProvider == .none && again.settings.threatIntelAPIKey.isEmpty)
        again.chooseThreatProvider(.abuseipdb)
        #expect(again.settings.threatIntelAPIKey == "main-key")
    }

    @Test func eachProviderGetsOnlyItsOwnKey() {
        var settings = AppSettings()
        settings.chooseThreatIntelProvider(.abuseipdb)
        settings.threatIntelAPIKey = "abuse"
        settings.chooseThreatIntelProvider(.otx)
        #expect(settings.threatIntelAPIKey.isEmpty)
        settings.threatIntelAPIKey = "otx"
        settings.chooseThreatIntelProvider(.none)
        settings.chooseThreatIntelProvider(.otx)
        #expect(settings.threatIntelAPIKey == "otx")
        settings.chooseThreatIntelProvider(.abuseipdb)
        #expect(settings.threatIntelAPIKey == "abuse" && settings.threatIntelParkedKeys == ["otx": "otx"])
        let slots = ThreatIntelProvider.allCases.map { AppSettings.parkedSecretID($0.rawValue) }
        #expect(Set(slots).count == slots.count && !slots.contains(ThreatIntelAccount.primaryID))
    }

    @Test func parkedKeysStayWithThisMac() {
        var foreign = AppSettings()
        foreign.threatIntelParkedKeys = ["abuseipdb": "foreign-key"]
        #expect(foreign.keepingLocal(from: AppSettings()).threatIntelParkedKeys.isEmpty)
    }

    @Test func nothingIsSentByItselfUnlessSwitchedOn() {
        #expect(!AppSettings().checkNewAddressesAutomatically)
    }
}
