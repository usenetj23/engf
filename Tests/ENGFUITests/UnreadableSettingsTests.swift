import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Unreadable settings") struct UnreadableSettingsTests {
    @Test func unreadableHostGroupsAreKeptAsideAndNamed() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("engf.sqlite")
        let saved = #"[{"id":"7A1D2C3B-0000-4000-8000-000000000001","kind":"somethingNew"}]"#
        do {
            let store = try Store(location: .file(url))
            try await store.save(profiles: [Profile(name: "Home", isFallback: true)])
            try await store.setSetting(StoreKey.hostGroups, saved)
        }
        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(!model.storeUnreadable)
        #expect(model.hostGroups.isEmpty)
        #expect(model.unreadableSettingKeys == [StoreKey.hostGroups])
        #expect(model.lastError?.title == "Some saved items could not be read")
        #expect(model.lastError?.message.contains("saved settings could not be read") == true)

        _ = model.addHostGroup(name: "Work", entries: ["work.example"])
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path)
        #expect(try raw.query("SELECT value FROM settings WHERE key = ?", [.text(Store.unreadableKey(StoreKey.hostGroups))]) { $0.text(0) } == [saved])
        await model.stop()
    }

    @Test func readableSettingsAreNotReported() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.unreadableSettingKeys.isEmpty)
        #expect(model.lastError?.title != "Some saved items could not be read")
        await model.stop()
    }

    @Test(arguments: [StoreKey.pause, StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder])
    func clearedSettingsAreNotReported(key: String) async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(key, "")
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.unreadableSettingKeys.isEmpty)
        #expect(model.lastError?.title != "Some saved items could not be read")
        #expect(try await store.setting(Store.unreadableKey(key)) == nil)
        await model.stop()
    }

    @Test func anEmptyTextIsReportedWhereNothingSavesOne() async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(StoreKey.hostGroups, "")
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.unreadableSettingKeys == [StoreKey.hostGroups])
        await model.stop()
    }

    @Test(arguments: [StoreKey.mode, StoreKey.filterEnabled, StoreKey.monitorOnly, StoreKey.lockdown, StoreKey.profileNetworks])
    func aDamagedSwitchIsReportedAndKept(key: String) async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(key, "damaged")
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        await model.flushPersistence()
        #expect(model.unreadableSettingKeys == [key])
        #expect(model.lastError?.title == "Some saved items could not be read")
        #expect(model.mode == .alert && model.filterEnabled && !model.monitorOnly && !model.lockdown)
        #expect(try await store.setting(key) == "damaged")
        await model.stop()
    }

    @Test(arguments: [StoreKey.mode, StoreKey.filterEnabled, StoreKey.monitorOnly, StoreKey.lockdown])
    func anEmptySwitchIsItsDefault(key: String) async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(key, "")
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.unreadableSettingKeys.isEmpty)
        #expect(model.mode == .alert && model.filterEnabled && !model.monitorOnly && !model.lockdown)
        await model.stop()
    }

    @Test func savedSwitchesAreRead() async throws {
        let store = try Store(location: .memory)
        for (key, value) in [(StoreKey.mode, OperatingMode.silentDeny.rawValue), (StoreKey.filterEnabled, "0"), (StoreKey.monitorOnly, "1"), (StoreKey.lockdown, "1")] {
            try await store.setSetting(key, value)
        }
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.mode == .silentDeny && !model.filterEnabled && model.monitorOnly && model.lockdown)
        #expect(model.unreadableSettingKeys.isEmpty)
        await model.stop()
    }

    @Test(arguments: ["", "[]"]) func anOrderSavedSinceBeatsTheCopySetAside(later: String) async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(Store.unreadableKey(StoreKey.savedEvaluationOrder), #"["7A1D2C3B-0000-4000-8000-000000000001"]"#)
        try await store.setSetting(StoreKey.savedEvaluationOrder, later)
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.savedOrder?.isEmpty != false && model.restoredSettingKeys.isEmpty)
        #expect(try await store.setting(Store.unreadableKey(StoreKey.savedEvaluationOrder)) == nil)
        await model.stop()
    }

    @Test func anOrderNotChangedSinceIsRestored() async throws {
        let store = try Store(location: .memory)
        let order = #"["7A1D2C3B-0000-4000-8000-000000000001"]"#
        try await store.setSetting(StoreKey.savedEvaluationOrder, order)
        try await store.setAside(StoreKey.savedEvaluationOrder)
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.savedOrder?.count == 1 && model.restoredSettingKeys == [StoreKey.savedEvaluationOrder])
        await model.stop()
    }

    @Test(arguments: [(StoreKey.mode, "silentAllow", "silentDeny"), (StoreKey.lockdown, "0", "1"), (StoreKey.filterEnabled, "0", "1"),
                      (StoreKey.monitorOnly, "1", "0"), (StoreKey.profileNetworks, "{}", "[]")])
    func aSwitchSavedSinceBeatsTheCopySetAside(key: String, copy: String, later: String) async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(Store.unreadableKey(key), copy)
        try await store.setSetting(key, later)
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        await model.flushPersistence()
        #expect(model.restoredSettingKeys.isEmpty && model.unreadableSettingKeys.isEmpty)
        #expect(try await store.setting(key) == later)
        #expect(try await store.setting(Store.unreadableKey(key)) == nil)
        await model.stop()
    }

    @Test func aDamagedSwitchCanBeChangedAndDoesNotStopDailyBackups() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(dir.appendingPathComponent("engf.sqlite")))
        try await store.setSetting(StoreKey.mode, "damaged")
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        model.dailyBackupDay = nil
        model.keepDailyBackupIfDue(now: Date())
        #expect(model.dailyBackupTask != nil)
        await model.dailyBackupTask?.value
        model.setMode(.silentDeny)
        await model.flushPersistence()
        #expect(try await store.setting(StoreKey.mode) == OperatingMode.silentDeny.rawValue)
        await model.stop()
    }

    @Test(arguments: [false, true]) func restoringABackupDropsTheCopiesItReplaces(takingEverything: Bool) async throws {
        let store = try Store(location: .memory)
        let backup = try await store.backup()
        for key in [StoreKey.appSettings, StoreKey.evaluationOrder] { try await store.setSetting(Store.unreadableKey(key), "[]") }
        try await store.restore(backup, takingEverything: takingEverything)
        #expect(try await store.setting(Store.unreadableKey(StoreKey.evaluationOrder)) == nil)
        #expect(try await store.setting(Store.unreadableKey(StoreKey.appSettings)) == (takingEverything ? nil : "[]"))
    }

    @Test func aDamagedRevertWindowIsReportedOnce() async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(StoreKey.revertWindow, "damaged")
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        await model.flushPersistence()
        #expect(model.revertWindow == nil)
        #expect(model.lastError?.message.contains("waiting to be put back") == true)
        #expect(try await store.setting(StoreKey.revertWindow) == "")
        #expect(try await store.setting(Store.unreadableKey(StoreKey.revertWindow)) == nil)
        await model.stop()
    }

    private static func storeWithBrokenSettings() async throws -> (dir: URL, url: URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        let url = dir.appendingPathComponent("engf.sqlite")
        let store = try Store(location: .file(url))
        try await store.save(profiles: [Profile(name: "Home", isFallback: true)])
        try await store.setSetting(StoreKey.appSettings, Self.newerSettings)
        return (dir, url)
    }

    static let newerSettings = #"{"historyRetentionDays": "a value from the future"}"#

    @Test func automaticWritesLeaveUnreadableSettingsAlone() async throws {
        let (dir, url) = try await Self.storeWithBrokenSettings()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(!model.settings.ruleSyncID.isEmpty, "an installation id in memory")
        model.updateSettings { $0.unusedRuleDays += 1 }
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path)
        #expect(try raw.query("SELECT value FROM settings WHERE key = ?", [.text(StoreKey.appSettings)]) { $0.text(0) } == [Self.newerSettings])
        #expect(model.heldSettingKeys.contains(StoreKey.appSettings))

        model.dailyBackupDay = nil
        model.keepDailyBackupIfDue(now: Date())
        #expect(model.dailyBackupTask == nil, "no daily backup of defaults")
        await model.stop()
    }

    @Test func aChangeTheUserMakesIsSaved() async throws {
        let (dir, url) = try await Self.storeWithBrokenSettings()
        defer { try? FileManager.default.removeItem(at: dir) }
        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        model.updateSettings(by: .user) { $0.unusedRuleDays = 77 }
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path)
        let saved = try raw.query("SELECT value FROM settings WHERE key = ?", [.text(StoreKey.appSettings)]) { $0.text(0) }
        #expect(saved.first?.contains("\"unusedRuleDays\":77") == true)
        #expect(try raw.query("SELECT value FROM settings WHERE key = ?", [.text(Store.unreadableKey(StoreKey.appSettings))]) { $0.text(0) } == [Self.newerSettings])
        await model.stop()
    }

    @Test func aBuildThatReadsTheCopyRestoresIt() async throws {
        let (dir, url) = try await Self.storeWithBrokenSettings()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
            await model.start()
            await model.flushPersistence()
            await model.stop()
        }
        var newer = AppSettings()
        newer.historyRetentionDays = 33
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("UPDATE settings SET value = ? WHERE key = ?",
                    [.text(String(decoding: try JSONEncoder().encode(newer), as: UTF8.self)), .text(Store.unreadableKey(StoreKey.appSettings))])

        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.settings.historyRetentionDays == 33)
        #expect(model.unreadableSettingKeys.isEmpty && model.restoredSettingKeys == [StoreKey.appSettings])
        #expect(model.lastError?.title == "Saved settings restored")
        #expect(try raw.query("SELECT COUNT(*) FROM settings WHERE key = ?", [.text(Store.unreadableKey(StoreKey.appSettings))]) { $0.int(0) } == [0])
        await model.stop()
    }
}
