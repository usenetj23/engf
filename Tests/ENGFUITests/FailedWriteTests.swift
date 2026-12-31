import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Failed writes") struct FailedWriteTests {
    private static func entry() -> LogEntry {
        LogEntry(at: Date(), appID: "com.example.mail", appName: "Mail", action: .allow, host: "imap.example.org", ip: "192.0.2.4", port: 993,
                 transport: .tcp, direction: .outgoing, interface: "en0", country: "PL", reason: "Rule", pid: 7, localPort: 50_000,
                 ruleID: nil, bundleID: "com.example.mail", path: "/Applications/Mail.app", signature: "Signed", userID: 501,
                 startedBy: "/sbin/launchd", route: nil)
    }

    private static func model() async throws -> (dir: URL, raw: SQLiteDatabase, model: AppModel) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        let url = dir.appendingPathComponent("engf.sqlite")
        let model = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await model.start()
        await model.flushPersistence()
        model.lastError = nil
        return (dir, try SQLiteDatabase(path: url.path), model)
    }

    @Test func logLinesOfAFailedWriteAreWrittenLater() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        try raw.execute("CREATE TRIGGER inject_log_failure BEFORE INSERT ON connection_log BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        let line = Self.entry()
        model.pendingLog = [line]
        await model.flushPersistence()

        #expect(model.pendingLog.map(\.host) == [line.host], "kept for the next flush")
        let message = try #require(model.lastError?.message)
        #expect(message.contains("SQLite error") && !message.contains("ENGFCore.SQLiteError") && !message.contains("INSERT"))

        try raw.execute("DROP TRIGGER inject_log_failure")
        await model.flushPersistence()
        #expect(model.pendingLog.isEmpty)
        #expect(try raw.query("SELECT host FROM connection_log", []) { $0.text(0) } == [line.host])
        await model.stop()
    }

    private static func trafficSum(_ raw: SQLiteDatabase) throws -> Int64 {
        try raw.query("SELECT COALESCE(MAX(bytes_in), 0) FROM traffic_buckets WHERE app_id = ?", [.text(T.slack.id)]) { $0.int(0) }.first ?? 0
    }

    @Test func trafficOfAFailedWriteIsWrittenLater() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        try raw.execute("CREATE TRIGGER inject_traffic_failure BEFORE INSERT ON traffic_buckets BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        model.ledger.record(app: T.slack, at: Date(), bytesIn: 100, bytesOut: 10, connections: 1)
        await model.flushPersistence()
        #expect(model.ledger.hasDirtyRows, "marked again in memory")

        try raw.execute("DROP TRIGGER inject_traffic_failure")
        await model.flushPersistence()
        #expect(!model.ledger.hasDirtyRows)
        #expect(try Self.trafficSum(raw) == 100)
        await model.stop()
    }

    @Test func aRetryDoesNotOverwriteNewerTraffic() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        try raw.execute("CREATE TRIGGER inject_traffic_failure BEFORE INSERT ON traffic_buckets WHEN NEW.bytes_in = 100 BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        let now = Date()
        model.ledger.record(app: T.slack, at: now, bytesIn: 100, connections: 1)
        model.flushDirtyState()
        model.ledger.record(app: T.slack, at: now, bytesIn: 50)
        await model.flushPersistence()
        #expect(try Self.trafficSum(raw) == 150)

        try raw.execute("DROP TRIGGER inject_traffic_failure")
        await model.flushPersistence()
        #expect(try Self.trafficSum(raw) == 150)
        await model.stop()
    }

    @Test func clearedTrafficDoesNotComeBackFromAFailedWrite() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        try raw.execute("CREATE TRIGGER inject_traffic_failure BEFORE INSERT ON traffic_buckets BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        model.ledger.record(app: T.slack, at: Date(), bytesIn: 100, connections: 1)
        await model.flushPersistence()
        try raw.execute("DROP TRIGGER inject_traffic_failure")
        model.clearHistory()
        await model.flushPersistence()
        #expect(try raw.query("SELECT COUNT(*) FROM traffic_buckets", []) { $0.int(0) } == [0])
        await model.stop()
    }

    @Test func clearedLogLinesDoNotComeBackFromAFailedWrite() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        try raw.execute("CREATE TRIGGER inject_log_failure BEFORE INSERT ON connection_log BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        model.pendingLog = [Self.entry()]
        model.flushDirtyState()
        model.clearHistory()
        await model.flushPersistence()
        #expect(model.pendingLog.isEmpty)
        try raw.execute("DROP TRIGGER inject_log_failure")
        await model.flushPersistence()
        #expect(try raw.query("SELECT COUNT(*) FROM connection_log", []) { $0.int(0) } == [0])
        await model.stop()
    }

    @Test func permanentErrorsAreNotRetried() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        await model.start()
        let readOnly = SQLiteError(code: 8, message: "attempt to write a readonly database", sql: "INSERT")
        model.persistenceFailed(readOnly, keeping: QueuedWrite(op: .log([Self.entry()]), generation: model.historyGeneration))
        #expect(model.pendingLog.isEmpty)
        #expect(model.lastError?.message.contains("cannot be written") == true)
        await model.stop()
    }

    @Test func retriesStopAfterRepeatedFailures() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        await model.start()
        let failure = SQLiteError(code: 19, message: "injected failure", sql: "INSERT")
        for _ in 0..<(AppModel.retryLimit + 3) {
            model.persistenceFailed(failure, keeping: QueuedWrite(op: .log([Self.entry()]), generation: model.historyGeneration))
        }
        #expect(model.pendingLog.count == AppModel.retryLimit)
        #expect(model.lastError?.title == "Couldn’t save changes")
        await model.stop()
    }

    private static func refusing(_ raw: SQLiteDatabase) throws {
        try raw.execute("""
            CREATE TRIGGER f1 BEFORE DELETE ON rules BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
            CREATE TRIGGER f2 BEFORE INSERT ON rules BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
            CREATE TRIGGER f3 BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
            CREATE TRIGGER f4 BEFORE INSERT ON profiles BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
            CREATE TRIGGER f5 BEFORE INSERT ON rule_groups BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
            CREATE TRIGGER f6 BEFORE INSERT ON settings BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
            CREATE TRIGGER f7 BEFORE DELETE ON rule_groups BEGIN SELECT RAISE(ABORT, 'injected failure'); END
            """)
    }

    private static func allowing(_ raw: SQLiteDatabase) throws {
        try raw.execute("DROP TRIGGER f1; DROP TRIGGER f2; DROP TRIGGER f3; DROP TRIGGER f4; DROP TRIGGER f5; DROP TRIGGER f6; DROP TRIGGER f7")
    }

    @Test func changesOfTheSetupThatFailedAreSavedLater() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        let group = model.addGroup(name: "Mine"), doomedGroup = model.addGroup(name: "Doomed"), profile = model.addProfile(name: "Doomed")
        let gone = Rule(action: .allow, condition: RuleCondition(app: .any, server: .host("gone.example")), groupID: group.id)
        let inGroup = Rule(action: .allow, condition: RuleCondition(app: .any, server: .host("group.example")), groupID: doomedGroup.id)
        model.addRule(gone)
        model.addRule(inGroup)
        await model.flushPersistence()
        model.lastError = nil
        try Self.refusing(raw)

        model.deleteRules([gone.id])
        #expect(model.deleteGroup(doomedGroup.id) && model.deleteProfile(profile.id))
        let late = model.addGroup(name: "Late")
        let deny = Rule(action: .deny, condition: RuleCondition(app: .any, server: .host("deny.example")), groupID: late.id)
        model.addRule(deny)
        model.updateSettings { $0.alertTimeout = 77 }
        await model.flushPersistence()
        #expect(model.lastError?.title == "Couldn’t save changes")
        #expect(model.hasUnsavedSetup && model.unsavedSetupText?.contains("injected failure") == true)
        #expect(throws: ModelError.self) { try model.requireSavedSetup() }

        for _ in 0..<(AppModel.retryLimit + 3) { await model.flushPersistence() }
        model.lastError = nil
        model.updateSettings { $0.alertTimeout = 78 }
        await model.flushPersistence()
        model.lastError = nil
        for _ in 0..<3 { await model.flushPersistence() }
        #expect(model.lastError == nil && model.hasUnsavedSetup)

        try Self.allowing(raw)
        await model.flushPersistence()
        await model.flushPersistence()
        #expect(!model.hasUnsavedSetup && model.unsavedSetupText == nil)
        await model.stop()

        let store = try Store(location: .file(dir.appendingPathComponent("engf.sqlite"))), saved = try await store.loadSnapshot()
        #expect(!saved.rules.contains { $0.id == gone.id || $0.id == inGroup.id })
        #expect(saved.rules.contains { $0.id == deny.id })
        #expect(saved.groups.contains { $0.id == late.id } && !saved.groups.contains { $0.id == doomedGroup.id })
        #expect(!saved.profiles.contains { $0.id == profile.id })
        #expect(try await store.loadAppSettings().alertTimeout == 78)
    }

    @Test func anOlderSettingIsNotSavedOverANewerOne() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        try raw.execute("CREATE TRIGGER refuse BEFORE INSERT ON settings WHEN NEW.value = 'old' BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        model.persist(.setting("example", "old"))
        model.persist(.setting("example", "new"))
        await model.flushPersistence()
        #expect(model.unsavedChanges.isEmpty)
        try raw.execute("DROP TRIGGER refuse")
        await model.flushPersistence()
        #expect(try raw.query("SELECT value FROM settings WHERE key = 'example'") { $0.text(0) } == ["new"])
        await model.stop()
    }

    @Test func aRuleThatIsBackIsNotRemovedLater() async throws {
        let (dir, raw, model) = try await Self.model()
        defer { try? FileManager.default.removeItem(at: dir) }
        let rule = Rule(action: .deny, condition: RuleCondition(app: .any, server: .host("back.example")), groupID: model.addGroup(name: "Mine").id)
        model.addRule(rule)
        await model.flushPersistence()
        try raw.execute("CREATE TRIGGER refuse BEFORE DELETE ON rules BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        model.deleteRules([rule.id])
        await model.flushPersistence()
        #expect(model.unsavedChanges.rules == [rule.id])
        model.addRule(rule)
        try raw.execute("DROP TRIGGER refuse")
        for _ in 0..<2 { await model.flushPersistence() }
        #expect(try raw.query("SELECT COUNT(*) FROM rules WHERE id = ?", [.text(rule.id.uuidString)]) { $0.int(0) } == [1])
        await model.stop()
    }
}
