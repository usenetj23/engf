import ENGFRust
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
        await #expect { try await store.replaceRules(RuleSetWrite(groups: [new], rules: [Fx.rule(.allow, group: new), Self.failingRule(group: new)], appGroups: [])) } throws: {
            ($0 as? Store.SetupCopyMissing)?.isWholeSet == true
        }

        let snap = try await Store(location: .file(url)).loadSnapshot()
        #expect(snap.groups == [old])
        #expect(snap.rules.map(\.id) == oldRules.map(\.id))
    }

    @Test func aSetThatIsRefusedLeavesNothingOfItAndNoAllowOfTheOneBefore() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), old = RuleGroup(name: "Old"), new = RuleGroup(name: "New")
        let allow = Fx.rule(.allow, server: .host("allow.example"), group: old), deny = Fx.rule(.deny, server: .host("deny.example"), group: old)
        try await store.save(groups: [old])
        try await store.save(rules: [allow, deny])
        let raw = try SQLiteDatabase(path: url.path)
        try raw.execute("CREATE TRIGGER refuse BEFORE INSERT ON settings WHEN NEW.key = 'schedules' BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        let set = RuleSetWrite(groups: [new], rules: [Fx.rule(.deny, server: .host("new.example"), group: new)], appGroups: [], settings: [StoreKey.schedules: "[]"])
        await #expect { try await store.replaceRules(set) } throws: { ($0 as? Store.SetupCopyMissing)?.isWholeSet == true }
        let held = try await store.loadSnapshot()
        #expect(held.groups == [old] && Set(held.rules.map(\.id)) == [allow.id, deny.id])
        #expect(held.rules.filter(\.isEnabled).map(\.id) == [deny.id])
        try raw.execute("DROP TRIGGER refuse")
        try await store.replaceRules(set)
        let saved = try await store.loadSnapshot()
        #expect(saved.groups == [new] && saved.rules.map(\.id) == set.rules.map(\.id))
    }

    @Test func replacingRulesWritesGroupsAndRulesTogether() async throws {
        let store = try Store(location: .memory)
        let old = RuleGroup(name: "Old")
        try await store.save(groups: [old])
        try await store.save(rules: [Fx.rule(.allow, group: old)])
        let new = RuleGroup(name: "New")
        let rules = [Fx.rule(.deny, server: .host("a.example"), group: new), Fx.rule(.allow, server: .host("b.example"), group: new)]
        try await store.replaceRules(RuleSetWrite(groups: [new], rules: rules, appGroups: []))
        let snap = try await store.loadSnapshot()
        #expect(snap.groups == [new])
        #expect(Set(snap.rules.map(\.id)) == Set(rules.map(\.id)))
    }

    @Test func cleaningUpLeavesNothingBehindAndSaysWhenItCannot() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        let isLeft = { ["", "-wal"].contains { (try? Data(contentsOf: URL(fileURLWithPath: url.path + $0)))?.range(of: Data("hunter2".utf8)) != nil } }
        try await store.setSetting("a", String(repeating: "hunter2 ", count: 4000))
        #expect(try await store.cleanUp(due: "due") == .notDue)
        try await store.setSettings(["a": "***", "due": "[]"])
        #expect(isLeft())
        let reader = try SQLiteDatabase(path: url.path)
        try reader.execute("BEGIN")
        _ = try reader.query("SELECT COUNT(*) FROM settings", []) { $0.int(0) }
        #expect(try await store.cleanUp(due: "due") == .unfinished)
        try reader.execute("COMMIT")
        let version = { try reader.query("PRAGMA schema_version", []) { $0.int(0) }.first }
        let before = try version()
        #expect(try await store.cleanUp(due: "due") == .done)
        #expect(try version() == before)
        #expect(!isLeft())
        #expect(try await store.setting("due") == "[]")
        try await store.setSetting("due", "")
        #expect(try await store.cleanUp(due: "due") == .notDue)
        try await store.setSetting("due", "[]")
        #expect(try await store.cleanUp(due: "due") == .done)
        #expect(try version() != before)
    }

    @Test func aCleanupNeedsRoomForTwoMoreCopies() {
        #expect(Store.hasRoom(for: 1_000_000_000, free: nil) && Store.hasRoom(for: 1_000_000_000, free: 2_100_000_000))
        #expect(!Store.hasRoom(for: 1_000_000_000, free: 2_000_000_000) && !Store.hasRoom(for: 0, free: 1_000_000))
    }

    @Test func settingsThatBelongTogetherAreWrittenTogether() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        try await store.setSetting("a", "old")
        try SQLiteDatabase(path: url.path).execute("CREATE TRIGGER refuse BEFORE INSERT ON settings WHEN NEW.key = 'due' BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        await #expect(throws: SQLiteError.self) { try await store.setSettings(["a": "new", "due": "[]"]) }
        #expect(try await store.setting("a") == "old")
    }

    @Test func groupsThatWaitInTheLibraryAreWrittenTogether() async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), setup = LiveSetup(), old = AppGroup(name: "Old"), new = AppGroup(name: "New")
        try await store.save(appGroups: [old])
        #expect(setup.load(.appGroups, try JSONEncoder().encode([old])) == .done)
        _ = try setup.run([.delete(.appGroups, old.id, .init(rules: 0)), .add(new, .init(rules: 0))]) { true }
        let raw = try SQLiteDatabase(path: url.path)
        try raw.execute("CREATE TRIGGER refuse BEFORE INSERT ON app_groups BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        let first = try #require(try setup.unwritten())
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(appGroups: first.appGroups, deleting: first.deletedAppGroups) }
        #expect(try await store.loadConfiguration().appGroups == [old])
        try raw.execute("DROP TRIGGER refuse")
        let again = try #require(try setup.unwritten())
        try await store.save(appGroups: again.appGroups, deleting: again.deletedAppGroups)
        setup.written(.appGroups, again.revision)
        #expect(try await store.loadConfiguration().appGroups == [new] && setup.unwritten() == nil)
    }

    private static func database(_ refusal: StaticString? = nil) throws -> (dir: URL, db: StoreDatabase) {
        let (dir, url) = try Self.fileStore()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let db = try StoreDatabase(path: url.path)
        try db.prepare()
        if let refusal { try SQLiteDatabase(path: url.path).execute(refusal) }
        return (dir, db)
    }

    private static func values(_ db: StoreDatabase) throws -> [String] {
        try ["a", "b", "c", "d"].flatMap { key in try db.query(.setting, [.text(key)]) { $0.text(0) } }
    }

    private static let refusesB: StaticString = "CREATE TRIGGER refuse BEFORE INSERT ON settings WHEN NEW.key = 'b' BEGIN SELECT RAISE(ABORT, 'injected failure'); END"
    private static let losesAtB: StaticString = "CREATE TRIGGER lose BEFORE INSERT ON settings WHEN NEW.key = 'b' BEGIN SELECT RAISE(ROLLBACK, 'injected failure'); END"

    @Test func innerTransactionRollsBackOnlyItsOwnPart() throws {
        let (dir, db) = try Self.database(Self.refusesB)
        defer { try? FileManager.default.removeItem(at: dir) }
        try db.transaction {
            try db.run(.saveSetting, [.text("a"), .text("1")])
            _ = try? db.transaction {
                try db.run(.saveSetting, [.text("c"), .text("2")])
                try db.run(.saveSetting, [.text("b"), .text("2")])
            }
            try db.transaction { try db.run(.saveSetting, [.text("d"), .text("3")]) }
        }
        #expect(try Self.values(db) == ["1", "3"])
    }

    @Test func outerFailureUndoesCommittedInnerParts() throws {
        let (dir, db) = try Self.database(Self.refusesB)
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(throws: SQLiteError.self) {
            try db.transaction {
                try db.transaction { try db.run(.saveSetting, [.text("a"), .text("1")]) }
                try db.run(.saveSetting, [.text("b"), .text("2")])
            }
        }
        #expect(try Self.values(db).isEmpty)
        try db.transaction { try db.run(.saveSetting, [.text("c"), .text("4")]) }
        #expect(try Self.values(db) == ["4"], "a later transaction starts cleanly")
    }

    @Test func aTransactionThatIsGoneEndsTheOuterOneToo() throws {
        let (dir, db) = try Self.database(Self.losesAtB)
        defer { try? FileManager.default.removeItem(at: dir) }
        var inner: Int32?
        let error = #expect(throws: SQLiteError.self) {
            try db.transaction {
                try db.run(.saveSetting, [.text("a"), .text("1")])
                do {
                    try db.transaction {
                        _ = try? db.run(.saveSetting, [.text("b"), .text("2")])
                        try db.run(.saveSetting, [.text("c"), .text("2")])
                    }
                } catch let error as SQLiteError { inner = error.code }
                try db.run(.saveSetting, [.text("d"), .text("3")])
            }
        }
        #expect(inner == 4 && error?.code == 4 && error?.message == "the transaction was rolled back" && db.depth == 0)
        #expect(try Self.values(db).isEmpty)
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

    @Test(arguments: [0, 1]) func aRuleSavedTwiceIsReadOnceAndCleanedUp(blockAt: Int) async throws {
        let (dir, url) = try Self.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let f = StoreTests.fixtures()
        var pair = [f.rules[0], f.rules[0]]
        for i in pair.indices { pair[i].action = .deny; pair[i].isEnabled = i == blockAt; pair[i].sortOrder = i }
        do {
            let store = try Store(location: .file(url))
            try await store.save(groups: f.groups)
            try await store.save(rules: [pair[0]])
        }
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("UPDATE rules SET id = lower(id)")
        try await Store(location: .file(url)).save(rules: [pair[1]])
        try raw.run("INSERT INTO rules (id, group_id, sort_order, enabled, json) VALUES ('unread', 'x', 0, 1, ?)", [.blob(Data("not json".utf8))])
        #expect(try raw.query("SELECT COUNT(*) FROM rules", []) { $0.int(0) } == [3])

        let store = try Store(location: .file(url))
        #expect(try await store.loadSnapshot().rules == [pair[blockAt]])
        #expect(try raw.query("SELECT id FROM rules ORDER BY id", []) { $0.text(0) } == [pair[0].id.uuidString, "unread"], "what cannot be read stays")
        try await store.deleteRules(ids: [pair[0].id])
        #expect(try await store.loadSnapshot().rules.isEmpty)
    }

    @Test func aBackupWithARuleTwiceIsRestored() async throws {
        let f = StoreTests.fixtures()
        var off = f.rules[0], on = f.rules[0]
        (off.action, on.action) = (.deny, .deny)
        (off.isEnabled, on.isEnabled) = (false, true)
        let source = try Store(location: .memory), store = try Store(location: .memory)
        try await source.save(groups: f.groups)
        var backup = try await source.backup()
        backup.rules = [off, on]
        try await store.restore(backup, takingEverything: false)
        #expect(try await store.loadSnapshot().rules == [on])
        let archive = RulesArchive(exportedAt: Fx.t0, groups: f.groups, rules: [off, on])
        #expect(try RulesArchive.decode(archive.encoded()).rules.map(\.isEnabled) == [true])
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


    @Test func aStatementRunsForEachItemUntilOneFails() throws {
        let (dir, db) = try Self.database(Self.refusesB)
        defer { try? FileManager.default.removeItem(at: dir) }
        for count in [0, 1, 100, 250] {
            let ids = (0..<count).map { "\(count)-\($0)" }
            try db.run(.saveApp, for: ids) { [.text($0), .blob(Data($0.utf8))] }
            #expect(try db.query(.apps) { $0.text(0) }.filter { $0.hasPrefix("\(count)-") } == ids)
        }
        #expect(throws: SQLiteError.self) { try db.run(.saveSetting, for: ["a", "b", "c"]) { [.text($0), .text($0)] } }
        #expect(try Self.values(db) == ["a"])
        #expect(throws: SQLiteError.self) { try db.run(.saveSetting, [.text("a")]) }
    }

    @Test func valuesComeBackAsTheyWere() throws {
        let (dir, db) = try Self.database()
        defer { try? FileManager.default.removeItem(at: dir) }
        try db.run(.saveEvidence, [.text("a\u{0}ż"), .text(""), .real(0.1), .int(Int64.min), .blob(Data())])
        let row = try #require(try db.query(.evidenceSizes) { [$0.text(0), "\($0.double(1))", "\($0.int(2))", $0.text(2), "\($0.isNull(1))", "\($0.isNull(9))"] }.first)
        #expect(row == ["a\u{0}ż", "0.1", "\(Int64.min)", "\(Int64.min)", "false", "true"])
        #expect(try db.query(.evidence, [.text("")]) { $0.isNull(0) ? nil : $0.data(0) } == [Data()], "nothing is not null")
        struct Injected: Error {}
        #expect(throws: Injected.self) { try db.query(.evidenceSizes) { _ in throw Injected() } }
    }

    @Test func swiftAndTheLibraryNumberTheStatementsAlike() throws {
        #expect(engf_database_statements() == Statement.allCases.count)
        let order = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../" + "rust/src/store/asked.rs"), encoding: .utf8)
            .split(separator: "\n").filter { $0.hasPrefix("    ") && $0.hasSuffix(",") }.map { $0.dropFirst(4).dropLast().replacing("_", with: "").lowercased() }
        #expect(order == Statement.allCases.map { "\($0)".lowercased() })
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
        let error = await #expect(throws: CocoaError.self) { try await store.copyDatabase(to: copy) }
        #expect((error?.userInfo[NSUnderlyingErrorKey] as? POSIXError)?.code == .EACCES && error?.code == .fileWriteNoPermission)
        let kinds: [CocoaError.Code] = [POSIXErrorCode.ENOSPC, .EROFS, .EACCES, .EIO].map(StoreDatabase.kind)
        #expect(kinds == [.fileWriteOutOfSpace, .fileWriteVolumeReadOnly, .fileWriteNoPermission, .fileWriteUnknown])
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
        let (dir, db) = try Self.database(Self.losesAtB)
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(throws: SQLiteError.self) {
            try db.transaction {
                try db.run(.saveSetting, [.text("a"), .text("1")])
                _ = try? db.transaction { try db.run(.saveSetting, [.text("b"), .text("2")]) }
                try db.run(.saveSetting, for: ["c", "d"]) { [.text($0), .text("2")] }
            }
        }
        #expect(try Self.values(db).isEmpty, "the later inserts were not committed alone")
        try db.transaction { try db.run(.saveSetting, [.text("d"), .text("3")]) }
        #expect(try Self.values(db) == ["3"])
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
