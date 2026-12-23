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
}
