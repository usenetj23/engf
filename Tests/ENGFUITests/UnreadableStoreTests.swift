import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

private final class CountingBackend: FilterBackend, @unchecked Sendable {
    let id = "counting"
    let statusStream = AsyncStream.makeStream(of: FilterStatus.self).stream
    let connectionEvents = AsyncStream.makeStream(of: ConnectionEvent.self).stream
    let trafficSamples = AsyncStream.makeStream(of: TrafficSampleEvent.self).stream
    let pendingAlerts = AsyncStream.makeStream(of: PendingAlert.self).stream
    private let lock = NSLock()
    private var _applied = 0, _enabled = 0
    var applied: Int { lock.withLock { _applied } }
    var enabledCalls: Int { lock.withLock { _enabled } }
    func start() async {}
    func stop() async {}
    func apply(configuration: FilterConfiguration) async { lock.withLock { _applied += 1 } }
    func setEnabled(_ enabled: Bool) async { lock.withLock { _enabled += 1 } }
    func resolve(alert: PendingAlert, decision: AlertDecision) async {}
}

@MainActor
@Suite("Unreadable store") struct UnreadableStoreTests {
    @Test func defaultsAreNeitherSavedNorSentToTheFilter() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("engf.sqlite")
        let home = Profile(name: "Home", isFallback: true)
        do {
            let store = try Store(location: .file(url))
            try await store.save(profiles: [home])
        }
        let raw = try SQLiteDatabase(path: url.path)
        try raw.execute("DROP TABLE rules")

        let backend = CountingBackend()
        let model = AppModel(store: try Store(location: .file(url)), backend: backend, evaluator: RuleEngineEvaluator())
        await model.start()
        model.setMode(.silentAllow, by: .app)
        await model.flushPersistence()

        #expect(model.storeUnreadable)
        #expect(model.lastError?.title == "eNGF could not read its data")
        #expect(backend.applied == 0 && backend.enabledCalls == 0, "the filter keeps what it last received")
        let names = try raw.query("SELECT json FROM profiles", []) { String(decoding: $0.data(0), as: UTF8.self) }
        #expect(names.count == 1 && names[0].contains("Home"), "no Default profile written")
        #expect(try raw.query("SELECT count(*) FROM settings WHERE key = 'activeProfileID'", []) { $0.int(0) } == [0])
        await model.stop()
    }

    private static func unreadableStore() async throws -> (dir: URL, url: URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        let url = dir.appendingPathComponent("engf.sqlite")
        do {
            let store = try Store(location: .file(url))
            try await store.save(profiles: [Profile(name: "Home", isFallback: true)])
        }
        let raw = try SQLiteDatabase(path: url.path)
        try raw.execute("DROP TABLE apps")
        return (dir, url)
    }

    @Test func unreadableHistoryRowDoesNotCloseTheStore() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("engf.sqlite")
        do {
            let store = try Store(location: .file(url))
            try await store.save(profiles: [Profile(name: "Home", isFallback: true)])
        }
        let raw = try SQLiteDatabase(path: url.path)
        _ = try raw.run("INSERT INTO connections (id, app_id, host, action, connection_count, bytes_in, bytes_out, last_seen, json) VALUES ('x', 'a', 'h', 'allow', 1, 0, 0, ?, ?)",
                        [.date(Date()), .blob(Data("not json".utf8))])
        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(!model.storeUnreadable && !model.persistenceClosed)
        #expect(model.lastError?.title == "Some saved items could not be read")
        #expect(model.lastError?.message.contains("connection history") == true)
        #expect(try raw.query("SELECT COUNT(*) FROM connections WHERE id = 'x'", []) { $0.int(0) } == [1], "the row stays")
        await model.stop()
    }

    @Test func aStoreInMemoryIsNoNewInstall() async throws {
        let backend = CountingBackend()
        let model = AppModel(store: AppModel.memoryStore(), backend: backend, evaluator: RuleEngineEvaluator())
        model.storeNotOpened(ModelError(title: "closed", message: "why"))
        await model.start()
        model.setMode(.silentAllow, by: .app)
        await model.flushPersistence()
        #expect(backend.applied == 0 && backend.enabledCalls == 0, "the filter keeps what it last received")
        #expect(!model.isFreshInstall && model.isLoaded && model.lastError?.title == "closed")
        var sent = 0
        model.onDNSProxyChanged = { _ in sent += 1 }
        model.onCaptureAccessChanged = { _ in sent += 1 }
        model.refreshDNSResolver()
        model.syncCaptureAccess()
        #expect(sent == 0, "the extensions keep what they have too")

        let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [Profile(name: "Office", isFallback: true)], blocklists: [],
                                    settings: AppSettings(), values: [:])
        await #expect(throws: ModelError.self, "it would be gone with the app") { try await model.restoreBackup(backup) }
        #expect(!model.isRestored, "the screens would say it is restored")
        await #expect(throws: ModelError.self, "an empty file over a good one") { try await model.backupData() }
        await #expect(throws: ModelError.self) { try await model.keyedBackupData(password: "long enough password") }
        #expect(throws: ModelError.self) { try model.exportRulesJSON() }
        #expect(model.filterRulesProblem != nil && model.filterRulesNote != nil, "the strip stays once the error is closed")
        await model.stop()
    }

    @Test func aFailedOpeningIsTold() throws {
        let file = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../Sources/ENGFUI/Model/AppModel.swift")
        #expect(try String(contentsOf: file, encoding: .utf8).contains("if let openError { model.storeNotOpened(openError) }"))
        let window = file.deletingLastPathComponent().deletingLastPathComponent().appending(path: "MainWindowRoot.swift")
        #expect(try String(contentsOf: window, encoding: .utf8).contains("!model.settings.hasCompletedOnboarding && !model.storeUnreadable"))
    }

    @Test func backupRestoresWhileTheStoreIsUnreadable() async throws {
        let (dir, url) = try await Self.unreadableStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let wanted = Profile(name: "Office", isFallback: true)
        let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [wanted], blocklists: [], settings: AppSettings(), values: [:])

        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.storeUnreadable)
        try await model.restoreBackup(backup)

        #expect(model.persistenceClosed && model.isRestored)
        #expect(FileManager.default.fileExists(atPath: dir.appendingPathComponent("before-restore.sqlite").path), "the unreadable database is set aside")
        let raw = try SQLiteDatabase(path: url.path)
        let names = try raw.query("SELECT json FROM profiles", []) { String(decoding: $0.data(0), as: UTF8.self) }
        #expect(names.count == 1 && names[0].contains("Office"))
        await model.stop()
    }

    @Test func withoutTheCopyOfTheSetupTheFilterStillGetsItsRules() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("engf.sqlite")
        do {
            let store = try Store(location: .file(url))
            try await store.putAsSwift(profiles: [Profile(name: "Home", isFallback: true)])
        }
        let blocker = dir.appendingPathComponent("Backups")
        try Data().write(to: blocker)
        let backend = CountingBackend()
        let model = AppModel(store: try Store(location: .file(url)), backend: backend, evaluator: RuleEngineEvaluator())
        await model.start()
        model.setMode(.silentAllow, by: .app)
        await model.flushPersistence()
        #expect(!model.storeUnreadable && !model.persistenceClosed && model.lastError?.title == "Some changes to your setup are not saved")
        #expect(backend.applied > 0 && model.profiles.contains { $0.name == "Home" })
        #expect(try await model.store.setting(StoreKey.mode) == OperatingMode.silentAllow.rawValue)
        await model.stop()

        try FileManager.default.removeItem(at: blocker)
        let next = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await next.start()
        #expect(!next.storeUnreadable && next.profiles.contains { $0.name == "Home" })
        #expect(FileManager.default.fileExists(atPath: blocker.appendingPathComponent("before-0.6.0.sqlite").path))
        await next.stop()
    }

    @Test func failedRestoreKeepsPersistenceClosed() async throws {
        let (dir, url) = try await Self.unreadableStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        let raw = try SQLiteDatabase(path: url.path)
        try raw.execute("DROP TABLE rules")
        let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [], blocklists: [], settings: AppSettings(), values: [:])
        await #expect(throws: (any Error).self) { try await model.restoreBackup(backup) }
        #expect(model.persistenceClosed)
        await model.stop()
    }

    @Test func defaultsAreNeitherSyncedNorRouted() async throws {
        let (dir, url) = try await Self.unreadableStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let folder = dir.appendingPathComponent("Sync", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        var routed = 0
        model.onRoutingChanged = { _ in routed += 1 }
        model.settings.ruleSyncFolders = [folder.path]
        model.settings.ruleSyncID = "abc"
        model.pushConfiguration()
        #expect(model.ruleSyncTask == nil)
        await model.writeRuleSyncFiles()
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)
        #expect(routed == 0)
        await model.stop()
    }
}
