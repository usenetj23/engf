import Foundation
import Testing
@testable import ENGFCore

@Suite("Store faults") struct StoreFaultTests {
    static func fileStore() throws -> (dir: URL, url: URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        return (dir, dir.appendingPathComponent("engf.sqlite"))
    }

    static func failingRule(group: RuleGroup) -> Rule { Fx.rule(.deny, server: .host("fail.example"), group: group) }

    static func failingRuleInserts(at url: URL) throws {
        let raw = try SQLiteDatabase(path: url.path)
        try raw.execute("CREATE TRIGGER inject_rule_failure BEFORE INSERT ON rules WHEN NEW.json LIKE '%fail.example%' BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
    }

    @Test func replacingRulesThatFailsHalfwayKeepsTheOldRules() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let old = RuleGroup(name: "Old")
        let oldRules = [Fx.rule(.allow, server: .domain("kept.example"), group: old)]
        let store = try Store(location: .file(url))
        try await store.save(groups: [old])
        try await store.save(rules: oldRules)
        try Self.failingRuleInserts(at: url)

        let new = RuleGroup(name: "New")
        await #expect(throws: SQLiteError.self) {
            try await store.replaceRules(groups: [new], rules: [Fx.rule(.allow, group: new), Self.failingRule(group: new)])
        }

        let snap = try await Store(location: .file(url)).loadSnapshot()
        #expect(snap.groups == [old])
        #expect(snap.rules.map(\.id) == oldRules.map(\.id))
    }

    @Test func replacingRulesWritesGroupsAndRulesTogether() async throws {
        let store = try Store(location: .memory)
        let old = RuleGroup(name: "Old")
        try await store.save(groups: [old])
        try await store.save(rules: [Fx.rule(.allow, group: old)])
        let new = RuleGroup(name: "New")
        let rules = [Fx.rule(.deny, server: .host("a.example"), group: new), Fx.rule(.allow, server: .host("b.example"), group: new)]
        try await store.replaceRules(groups: [new], rules: rules)
        let snap = try await store.loadSnapshot()
        #expect(snap.groups == [new])
        #expect(Set(snap.rules.map(\.id)) == Set(rules.map(\.id)))
    }

    @Test func innerTransactionRollsBackOnlyItsOwnPart() throws {
        let db = try SQLiteDatabase(path: ":memory:")
        try db.execute("CREATE TABLE t (v INTEGER NOT NULL)")
        try db.transaction {
            try db.run("INSERT INTO t (v) VALUES (?)", [.int(1)])
            _ = try? db.transaction {
                try db.run("INSERT INTO t (v) VALUES (?)", [.int(2)])
                try db.run("INSERT INTO t (v) VALUES (?)", [.null])
            }
            try db.transaction { try db.run("INSERT INTO t (v) VALUES (?)", [.int(3)]) }
        }
        #expect(try db.query("SELECT v FROM t ORDER BY v", []) { $0.int(0) } == [1, 3])
    }

    @Test func outerFailureUndoesCommittedInnerParts() throws {
        let db = try SQLiteDatabase(path: ":memory:")
        try db.execute("CREATE TABLE t (v INTEGER NOT NULL)")
        #expect(throws: SQLiteError.self) {
            try db.transaction {
                try db.transaction { try db.run("INSERT INTO t (v) VALUES (?)", [.int(1)]) }
                try db.run("INSERT INTO t (v) VALUES (?)", [.null])
            }
        }
        #expect(try db.query("SELECT COUNT(*) FROM t", []) { $0.int(0) } == [0])
        try db.transaction { try db.run("INSERT INTO t (v) VALUES (?)", [.int(4)]) }
        #expect(try db.query("SELECT v FROM t", []) { $0.int(0) } == [4], "a later transaction starts cleanly")
    }


    static func connectionJSON(state: String) throws -> (id: String, json: Data) {
        let flow = StoreTests.fixtures().flow
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(flow)) as? [String: Any])
        object["state"] = state
        object["id"] = "future-\(UUID().uuidString)"
        return (try #require(object["id"] as? String), try JSONSerialization.data(withJSONObject: object))
    }

    @Test func historyRowWithoutColumnsThatDoesNotDecodeIsSkippedAndCounted() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let f = StoreTests.fixtures()
        let profile = f.profile
        do {
            let store = try Store(location: .file(url))
            try await store.save(profiles: [profile])
            try await store.save(connections: [f.flow])
        }
        let future = try Self.connectionJSON(state: "teleporting")
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("INSERT INTO connections (id, app_id, host, action, connection_count, bytes_in, bytes_out, last_seen, json, layout) VALUES (?, 'a', 'h', 'allow', 1, 0, 0, ?, ?, 0)",
                    [.text(future.id), .date(Date()), .blob(future.json)])
        try raw.run("INSERT INTO connections (id, app_id, host, action, connection_count, bytes_in, bytes_out, last_seen, json) VALUES ('damaged', 'a', 'h', 'allow', 1, 0, 0, ?, ?)",
                    [.date(Date()), .blob(Data("not json".utf8))])

        let snap = try await Store(location: .file(url)).loadSnapshot()
        #expect(snap.connections.map(\.id) == [f.flow.id])
        #expect(snap.skippedConnections == 2)
        #expect(snap.skippedRows == 0)
        #expect(snap.profiles == [profile])
        #expect(try raw.query("SELECT COUNT(*) FROM connections", []) { $0.int(0) } == [3], "the rows stay")
    }

    @Test func historyRowWhoseColumnsAndJSONBothFailIsSkipped() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let f = StoreTests.fixtures()
        let other = Connection(app: Fx.slack, endpoint: Endpoint(host: "b.example", ip: "203.0.113.9", port: 443, transport: .tcp),
                               firstSeen: Fx.t0, verdict: Verdict(action: .allow, source: .rule(f.rules[0].id), reason: "r"))
        do {
            let store = try Store(location: .file(url))
            try await store.save(connections: [f.flow, other])
        }
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("UPDATE connections SET state = 'teleporting', json = ?, layout = 2 WHERE id = ?", [.blob(Data("not json".utf8)), .text(other.id)])

        let snap = try await Store(location: .file(url)).loadSnapshot()
        #expect(snap.connections.map(\.id) == [f.flow.id])
        #expect(snap.skippedConnections == 1)
    }

    @Test func programRowThatDoesNotDecodeIsSkipped() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        do { try await Store(location: .file(url)).saveApps([Fx.slack]) }
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("INSERT INTO apps (id, json) VALUES ('broken', ?)", [.blob(Data("not json".utf8))])
        #expect(try await Store(location: .file(url)).loadApps() == [Fx.slack])
    }


    @Test func missingSettingsAreDefaultsAndNothingIsSetAside() async throws {
        let store = try Store(location: .memory)
        let read = try await store.readAppSettings()
        #expect(read.unreadable == false)
        #expect(try await store.setting(Store.unreadableKey(StoreKey.appSettings)) == nil)
    }

    @Test func unreadableSettingsAreSetAsideBeforeTheDefaultsAreSaved() async throws {
        let store = try Store(location: .memory)
        let saved = #"{"historyRetentionDays": "#
        try await store.setSetting(StoreKey.appSettings, saved)
        let read = try await store.readAppSettings()
        #expect(read.unreadable)
        #expect(try await store.setting(Store.unreadableKey(StoreKey.appSettings)) == saved)

        try await store.setSetting(StoreKey.appSettings, "newer and also unreadable")
        _ = try await store.loadAppSettings()
        #expect(try await store.setting(Store.unreadableKey(StoreKey.appSettings)) == "newer and also unreadable")
    }

    @Test func aCopyThisBuildReadsIsPutBackAndRemoved() async throws {
        let store = try Store(location: .memory)
        var newer = AppSettings()
        newer.historyRetentionDays = 33
        let json = String(decoding: try JSONEncoder().encode(newer), as: UTF8.self)
        try await store.setSetting(StoreKey.appSettings, "defaults an older build wrote")
        try await store.setSetting(Store.unreadableKey(StoreKey.appSettings), json)

        let read = try await store.readAppSettings()
        #expect(read.restored && !read.unreadable)
        #expect(read.settings.historyRetentionDays == 33)
        #expect(try await store.setting(StoreKey.appSettings) == json)
        #expect(try await store.setting(Store.unreadableKey(StoreKey.appSettings)) == nil)
    }

    @Test func readableSettingsAreNotSetAside() async throws {
        let store = try Store(location: .memory)
        try await store.saveAppSettings(AppSettings())
        #expect(try await store.readAppSettings().unreadable == false)
        try await store.setAside("noSuchKey")
        #expect(try await store.setting(Store.unreadableKey("noSuchKey")) == nil)
    }


    @Test func errorsReadAsSentencesWithoutTheStatement() {
        let full = SQLiteError(code: 13, message: "database or disk is full", sql: "INSERT INTO connection_log (at) VALUES (?)")
        #expect(full.localizedDescription == "The disk is full (SQLite error 13).")
        let extended = SQLiteError(code: 266, message: "disk I/O error", sql: "COMMIT")
        #expect(extended.localizedDescription == "The disk could not be read or written (SQLite error 266).")
        let other = SQLiteError(code: 19, message: "injected failure", sql: "INSERT")
        #expect(other.localizedDescription == "eNGF's database reported an error: injected failure (SQLite error 19).")
        #expect(full.description.contains("INSERT INTO connection_log"), "the log keeps the statement")
        #expect(SQLiteError(code: 8, message: "", sql: "").isPermanent && SQLiteError(code: 26, message: "", sql: "").isPermanent)
        #expect(!full.isPermanent && !extended.isPermanent && !other.isPermanent)
    }


    @Test func reusedStatementRunsEachRowAndRecoversFromAFailedOne() throws {
        let db = try SQLiteDatabase(path: ":memory:")
        try db.execute("CREATE TABLE t (k INTEGER PRIMARY KEY, v TEXT NOT NULL)")
        try db.reusing("INSERT INTO t (k, v) VALUES (?, ?)") { insert in
            for k in 1...100 { try insert.run([.int(k), .text("v\(k)")]) }
            #expect(throws: SQLiteError.self) { try insert.run([.int(1), .text("again")]) }
            #expect(throws: SQLiteError.self) { try insert.run([.int(101), .null]) }
            try insert.run([.int(102), .text("after")])
        }
        #expect(try db.query("SELECT COUNT(*), MAX(k) FROM t", []) { [$0.int(0), $0.int(1)] }.first == [101, 102])
        #expect(try db.query("SELECT v FROM t WHERE k = 1", []) { $0.text(0) } == ["v1"])
    }

    @Test func bulkWritesRoundTrip() async throws {
        let store = try Store(location: .memory)
        let list = Fx.blocklist((0..<2_000).map { "host\($0).example" }, name: "Many")
        try await store.save(blocklist: list)
        let loaded = try #require(try await store.loadSnapshot().blocklists.first)
        #expect(loaded.entries.count == 2_000)
        let flows = StoreTests.fixtures().flow
        try await store.save(connections: [flows])
        try await store.save(connections: [flows])
        #expect(try await store.loadSnapshot().connections == [flows])
    }


    @Test func textWithANulRoundTripsWhole() async throws {
        let store = try Store(location: .memory)
        let value = "evil.example\u{0}.trusted.example"
        try await store.setSetting("host", value)
        #expect(try await store.setting("host") == value)
    }

    @Test func emptyBlobIsNotNull() throws {
        let db = try SQLiteDatabase(path: ":memory:")
        try db.execute("CREATE TABLE t (b BLOB NOT NULL)")
        try db.run("INSERT INTO t (b) VALUES (?)", [.blob(Data())])
        #expect(try db.query("SELECT length(b) FROM t", []) { $0.int(0) } == [0])
    }

    @Test func fileStoreKeepsWAL() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try Store(location: .file(url))
        let raw = try SQLiteDatabase(path: url.path)
        #expect(try raw.query("PRAGMA journal_mode", []) { $0.text(0) } == ["wal"])
    }

    @Test func databaseCopyIsPrivateAndReplacesThePreviousOne() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        try await store.setSetting("k", "v")
        let copy = dir.appendingPathComponent("before-restore.sqlite")
        try Data("previous".utf8).write(to: copy)
        try await store.copyDatabase(to: copy)

        let mode = try #require(try FileManager.default.attributesOfItem(atPath: copy.path)[.posixPermissions] as? Int)
        #expect(mode & 0o777 == 0o600)
        let raw = try SQLiteDatabase(path: copy.path)
        #expect(try raw.query("SELECT value FROM settings WHERE key = 'k'", []) { $0.text(0) } == ["v"])
        let left = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasPrefix(".copy-") }
        #expect(left.isEmpty, "the private folder is removed")
    }

    @Test func failedDatabaseCopyKeepsThePreviousOne() async throws {
        let (dir, url) = try Self.fileStore()
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.appendingPathComponent("Backups").path)
            try? FileManager.default.removeItem(at: dir)
        }
        let store = try Store(location: .file(url))
        let folder = dir.appendingPathComponent("Backups")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let copy = folder.appendingPathComponent("before-restore.sqlite")
        try Data("previous".utf8).write(to: copy)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path)
        await #expect(throws: (any Error).self) { try await store.copyDatabase(to: copy) }
        #expect(try Data(contentsOf: copy) == Data("previous".utf8))
    }

    @Test func backupReadsTheSetupWithoutHistory() async throws {
        let store = try Store(location: .memory)
        let f = StoreTests.fixtures()
        try await store.save(groups: f.groups)
        try await store.save(rules: f.rules)
        try await store.save(connections: [f.flow])
        let setup = try await store.loadConfiguration()
        #expect(setup.rules.count == f.rules.count && setup.connections.isEmpty && setup.trafficRows.isEmpty)
        #expect(try await store.backup().rules.count == f.rules.count)
    }

    @Test func lostTransactionIsNotContinuedOutsideIt() throws {
        let db = try SQLiteDatabase(path: ":memory:")
        try db.execute("CREATE TABLE t (v INTEGER NOT NULL)")
        struct Injected: Error {}
        #expect(throws: SQLiteError.self) {
            try db.transaction {
                try db.run("INSERT INTO t (v) VALUES (?)", [.int(1)])
                _ = try? db.transaction {
                    try db.execute("ROLLBACK")
                    throw Injected()
                }
                try db.run("INSERT INTO t (v) VALUES (?)", [.int(2)])
            }
        }
        #expect(try db.query("SELECT COUNT(*) FROM t", []) { $0.int(0) } == [0], "the second insert was not committed alone")
        try db.transaction { try db.run("INSERT INTO t (v) VALUES (?)", [.int(3)]) }
        #expect(try db.query("SELECT v FROM t", []) { $0.int(0) } == [3])
    }

    @Test func unfinishedCopiesAreRemovedAtLaunch() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let left = dir.appendingPathComponent(".copy-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: left, withIntermediateDirectories: true)
        try Data("partial".utf8).write(to: left.appendingPathComponent("before-restore.sqlite"))
        _ = try Store(location: .file(url))
        #expect(!FileManager.default.fileExists(atPath: left.path))
    }
}
