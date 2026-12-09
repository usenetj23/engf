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
}
