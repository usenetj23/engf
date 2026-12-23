import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Restoring a backup in the app") struct SettingsBackupModelTests {
    @Test func nothingFromMemoryOverwritesWhatWasRestored() async throws {
        let source = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        source.bootstrapDefaults()
        let wanted = try #require(source.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: source.groups[0].id)))
        let backup = try SettingsBackup.decode(try await source.backupData())

        let store = try Store(location: .memory)
        let target = AppModel(store: store, evaluator: CachedRuleEvaluator())
        target.bootstrapDefaults()
        try await target.restoreBackup(backup)
        _ = target.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.browser.ref())), groupID: target.groups[0].id))
        await target.flushPersistence()
        #expect(try await store.loadSnapshot().rules.map(\.id) == [wanted.id])
    }

    @Test func aProgramHeldForItsReportStaysHeldOnAnotherMac() async throws {
        let app = AppIdentity(name: "Fresh", bundleID: "com.example.fresh", path: "/bin/ls", signing: .developer("Example", team: "ABCDE12345"))
        let source = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        source.bootstrapDefaults()
        source.isLoaded = true
        source.updateSettings { $0.newAppReportDays = 1; $0.newAppsHeld = true; $0.ruleSyncID = "first" }
        source.handle(.opened(T.flow(app, host: "api.fresh.example", ip: "203.0.113.1")))
        source.refreshConnections()
        source.finishNewAppWatches(now: Date().addingTimeInterval(2 * 86_400))
        let hold = try #require(source.rules.first)
        let backup = try SettingsBackup.decode(try await source.backupData())

        let store = try Store(location: .memory)
        let old = AppModel(store: store, evaluator: CachedRuleEvaluator())
        old.bootstrapDefaults()
        try await old.restoreBackup(backup)
        let target = AppModel(store: store, evaluator: CachedRuleEvaluator())
        await target.start()
        #expect(target.newApps.watches.map(\.ruleID) == [hold.id] && target.newApps.watches.first?.isReady == true)
        #expect(target.evaluate(ConnectionRequest(app: app, host: "api.fresh.example", ip: "203.0.113.1", port: 443))?.action == .deny)
        await target.stop()
    }
}
