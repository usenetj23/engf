import Foundation
import os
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
        #expect(model.lastError?.message.contains("1 saved setting could not be read") == true)

        _ = model.addHostGroup(name: "Work", entries: ["work.example"])
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path)
        #expect(try raw.query("SELECT value FROM settings WHERE key = ?", [.text(Store.unreadableKey(StoreKey.hostGroups))]) { $0.text(0) } == [saved])
        await model.stop()
    }

    @Test(arguments: [true, false]) func customRulesThatCannotBeReadAreReportedAndKept(isWhole: Bool) async throws {
        let store = try Store(location: .memory), clause = CustomRuleClause(field: .remotePort, op: .equals, values: ["22"])
        let good = CustomAlertRule(title: "Good", clauses: [clause]), text = try CustomAlertRuleJSON.exportRules([CustomAlertRule(title: "Later", clauses: [clause]), good])
        let at = try #require(text.range(of: "\"equals\""))
        let saved = isWhole ? text.replacingOccurrences(of: "\"version\" : 1", with: "\"version\" : 2") : text.replacingCharacters(in: at, with: "\"soundsLike\"")
        #expect(saved != text)
        try await store.setSetting(StoreKey.customAlertRules, saved)
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.customRules.rules.map(\.title) == (isWhole ? [] : ["Good"]))
        #expect(model.unreadableSettingKeys == (isWhole ? [StoreKey.customAlertRules] : []))
        #expect(model.lastError?.title == "Some saved items could not be read")
        try model.addCustomRule(CustomAlertRule(title: "New", clauses: [clause]))
        await model.flushPersistence()
        let now = try #require(await store.setting(StoreKey.customAlertRules))
        #expect(now.contains("\"New\"") && now.contains("soundsLike") == !isWhole)
        #expect(try await store.setting(Store.unreadableKey(StoreKey.customAlertRules)) == (isWhole ? saved : nil))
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


    private final class Counting: FilterBackend, @unchecked Sendable {
        private let count = OSAllocatedUnfairLock(initialState: 0)
        var sent: Int { count.withLock { $0 } }
        func apply(configuration: FilterConfiguration) async { count.withLock { $0 += 1 } }
        let id = "counting"
        let statusStream = AsyncStream.makeStream(of: FilterStatus.self).stream
        let connectionEvents = AsyncStream.makeStream(of: ConnectionEvent.self).stream
        let trafficSamples = AsyncStream.makeStream(of: TrafficSampleEvent.self).stream
        let pendingAlerts = AsyncStream.makeStream(of: PendingAlert.self).stream
        func start() async {}
        func stop() async {}
        func setEnabled(_ enabled: Bool) async {}
        func resolve(alert: PendingAlert, decision: AlertDecision) async {}
    }

    private func started(_ settings: String) async throws -> (model: AppModel, filter: Counting, store: Store) {
        let store = try Store(location: .memory), filter = Counting()
        try await store.setSetting(StoreKey.appSettings, settings)
        let model = AppModel(store: store, backend: filter, evaluator: RuleEngineEvaluator())
        await model.start()
        return (model, filter, store)
    }

    @Test func oneDamagedSettingLeavesTheOthersAsTheyAre() async throws {
        let (model, filter, _) = try await started(#"{"historyRetentionDays":"later","unusedRuleDays":77,"readServerNames":"later","blocksWhenClosed":true}"#)
        #expect(model.settings.unusedRuleDays == 77 && model.settings.blocksWhenClosed)
        #expect(model.settings.readServerNames, "the stricter value stands in for one that protects")
        #expect(model.damagedSettings.others.sorted() == ["historyRetentionDays", "readServerNames"])
        #expect(model.lastError?.message.contains("2 saved settings could not be read") == true)
        #expect(filter.sent > 0 && model.filterRulesProblem == nil)
        await model.stop()
    }

    @Test func theFilterKeepsItsRulesUntilTheSettingIsSetAnew() async throws {
        let (model, filter, store) = try await started(#"{"callModeOn":"later","alertTimeout":60}"#)
        #expect(filter.sent == 0 && model.damagedSettings.ofFilter == ["callModeOn"] && model.filterRulesProblem?.contains("callModeOn") == true)
        model.updateSettings(by: .user) { $0.alertTimeout = 90 }
        await model.flushPersistence()
        await model.configurationSent?.value
        #expect(filter.sent == 0, "another setting does not say what this one should be")
        #expect(try await store.setting(StoreKey.appSettings)?.contains(#""callModeOn":"later""#) == true)
        let again = Counting(), second = AppModel(store: store, backend: again, evaluator: RuleEngineEvaluator())
        await second.start()
        #expect(again.sent == 0 && second.settings.alertTimeout == 90)
        await second.stop()

        model.updateSettings(by: .user) { $0.callModeOn = true }
        await model.flushPersistence()
        await model.configurationSent?.value
        #expect(filter.sent > 0 && model.filterRulesProblem == nil && model.damagedSettings.all.isEmpty)
        #expect(try await store.readAppSettings().unreadable == false)
        await model.stop()
    }

    @Test func aFilterWithoutRulesGetsThese() async throws {
        let (model, filter, _) = try await started(#"{"callModeOn":"later"}"#)
        var watch = ConfigurationWatch()
        for digest in ["ab", ""] {
            _ = watch.heard(digest: digest, at: Date())
            model.extensionHealth = watch.health
        }
        await model.configurationSent?.value
        #expect(filter.sent == 0 && model.filterRulesProblem != nil)
        _ = watch.heard(digest: ConfigurationWatch.noRules, at: Date())
        model.extensionHealth = watch.health
        await model.configurationSent?.value
        #expect(filter.sent == 1 && model.filterRulesProblem == nil && model.damagedSettings.ofFilter == ["callModeOn"])
        await model.stop()
    }

    @Test func noOtherWayLeadsToTheFilter() async throws {
        let (model, filter, _) = try await started(#"{"callModeOn":"later"}"#)
        await model.deliver(model.engineConfiguration)
        model.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("a.example")), lifetime: .untilLogout, groupID: try #require(model.groups.first).id))
        await model.sessionWillEnd()
        model.setFilterEnabled(false)
        model.setMonitorOnly(true)
        model.pauseProtection(for: 60)
        try await Task.sleep(for: .milliseconds(100))
        #expect(filter.sent == 0 && model.holdsFilterBack)
        await model.stop()
    }

    @Test(arguments: 0..<4) func whatIsStricterThanBeforeIsSent(_ way: Int) async throws {
        let (model, filter, _) = try await started(#"{"callModeOn":"later"}"#)
        switch way {
        case 0: model.setLockdown(true)
        case 1: model.pauseProtection(for: 60); model.resumeProtection()
        case 2: model.setMonitorOnly(true); model.setMonitorOnly(false)
        default: model.setFilterEnabled(false); model.setFilterEnabled(true)
        }
        for _ in 0..<200 where filter.sent == 0 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(filter.sent > 0 && !model.holdsFilterBack && model.filterRulesProblem == nil)
        #expect(model.damagedSettingsProblem?.contains("Defaults are used") == true)
        await model.stop()
    }

    @Test func protectionOfDNSStaysAsItIs() async throws {
        let (model, filter, _) = try await started(#"{"dnsProtectionEnabled":"later"}"#)
        var given = 0
        model.onDNSProxyChanged = { _ in given += 1 }
        model.refreshDNSResolver()
        #expect(given == 0 && filter.sent > 0 && model.damagedSettingsProblem?.contains("DNS protection stays") == true)
        model.updateSettings(by: .user) { $0.dnsProtectionEnabled = true }
        #expect(given > 0 && model.damagedSettingsProblem == nil)
        await model.stop()
    }

    @Test func aLimitSetAnewCounts() async throws {
        let (model, filter, store) = try await started(#"{"appLimits":"later"}"#)
        #expect(filter.sent == 0)
        let app = AppIdentity(name: "a", path: "/a", signing: CodeSigning(kind: .unsigned))
        model.updateLimit(for: app) { $0.dailyBytes = 5 }
        await model.flushPersistence()
        await model.configurationSent?.value
        #expect(filter.sent > 0 && model.damagedSettings.all.isEmpty)
        #expect(try await store.readAppSettings().settings.appLimits.count == 1)
        await model.stop()
    }

    @Test func theEndpointExtensionIsStillHeard() async throws {
        let (model, _, _) = try await started(#"{"captureAccessRules":"later","captureAccessMode":"monitor"}"#)
        var given = 0
        model.onCaptureAccessChanged = { if $0 != nil { given += 1 } }
        model.connectedDespiteDamage = false
        model.syncCaptureAccess()
        model.syncCaptureAccess()
        #expect(given == 1)
        await model.stop()
    }

    @Test func defaultsCanBeTaken() async throws {
        let (model, filter, store) = try await started(#"{"callModeOn":"later","captureAccessMode":7,"unusedRuleDays":77}"#)
        var given = 0
        model.onCaptureAccessChanged = { _ in given += 1 }
        model.syncCaptureAccess()
        #expect(filter.sent == 0 && given == 0 && model.damagedSettings.ofEndpoint == ["captureAccessMode"])
        model.acceptDamagedSettings()
        await model.flushPersistence()
        await model.configurationSent?.value
        #expect(filter.sent > 0 && given == 1 && model.damagedSettings.all.isEmpty && model.filterRulesProblem == nil)
        let read = try await store.readAppSettings()
        #expect(!read.unreadable && read.settings.unusedRuleDays == 77 && !read.settings.callModeOn)
        await model.stop()
    }
}
