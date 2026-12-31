import Foundation
import Testing
@testable import ENGFCore

@Suite struct PublishedStoreTests {
    static let versions = ["0.1.0", "0.1.2", "0.1.3", "0.2.0", "0.2.1", "0.3.0", "0.4.0", "0.5.0", "0.5.1", "0.5.2"]

    static func text(_ version: String, _ name: String) throws -> Data {
        let folder = try #require(Bundle.module.url(forResource: "PublishedStores", withExtension: nil))
        return try Data(contentsOf: folder.appendingPathComponent(version).appendingPathComponent(name))
    }

    static func withStore(_ version: String, _ body: (Store) async throws -> Void) async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-published-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let database = folder.appendingPathComponent("engf.sqlite")
        try SQLText.load(String(decoding: text(version, "store.sql"), as: UTF8.self), into: database.path)
        try await body(Store(location: .file(database)))
    }

    private static func values(_ version: String) throws -> [String] {
        String(decoding: try text(version, "values.txt"), as: UTF8.self).split(separator: "\n").map { line in
            String(line).replacing(/^settings\[0\]\.menuBarFigures(\[\d\])/) { "settings[0].menuBarWidgets.items\($0.1).figure" }
        }
    }

    @Test(arguments: versions) func theStoreIsReadWithEveryValue(_ version: String) async throws {
        let expected = try Self.values(version)
        try await Self.withStore(version) { store in
            #expect(await store.schemaVersion == Store.latestSchemaVersion)
            #expect(try await store.loadSnapshot().skippedRows == 0)
            let missing = Set(expected).subtracting(try await StoredValues.of(store))
            #expect(missing.isEmpty, "\(missing.sorted().prefix(20).joined(separator: "\n"))")
        }
    }

    @Test(arguments: versions) func theTablesEndLikeNewOnes(_ version: String) async throws {
        func tables(_ db: SQLiteDatabase) throws -> [String] {
            try db.query("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name", []) { "\($0.text(0)) \($0.text(1)) \($0.text(2))" }
        }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-tables-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let new = dir.appendingPathComponent("new.sqlite")
        try StoreDatabase(path: new.path).prepare()
        let expected = try tables(SQLiteDatabase(path: new.path))
        try await Self.withStore(version) { store in
            let found = try tables(SQLiteDatabase(path: #require(store.url).path, isReadOnly: true))
            #expect(found == expected && found.count > 15)
        }
    }

    @Test(arguments: versions) func theBackupIsReadWithEveryValue(_ version: String) throws {
        let read = Set(try StoredValues.of(SettingsBackup.decode(Self.text(version, "backup.json"))))
        let missing = try Self.values(version).filter { !$0.hasPrefix("settings") && !read.contains($0) }
        #expect(missing.isEmpty, "\(missing.prefix(20).joined(separator: "\n"))")
    }

    @Test(arguments: versions) func theLibraryReadsWhatSwiftReads(_ version: String) async throws {
        func same(_ item: Data, _ form: SavedForm, _ dates: SavedForm.Dates) throws {
            let text = String(decoding: item, as: UTF8.self), swift = try #require(form.swift(item, dates), "\(text)")
            #expect(try form.rust(item, dates).map { String(decoding: $0, as: UTF8.self) } == SavedFormTests.inOrder(swift), "\(text)")
        }
        func items(_ text: String?) throws -> [Data] {
            try (JSONSerialization.jsonObject(with: Data((text ?? "[]").utf8)) as? [Any] ?? []).map { try JSONSerialization.data(withJSONObject: $0) }
        }
        let forms = SavedForm.all
        try await Self.withStore(version) { store in
            let path = try #require(store.url).path
            for (table, form) in [("rules", forms[0]), ("rule_groups", forms[1]), ("app_groups", forms[2]), ("profiles", forms[6]), ("blocklists", forms[7])] {
                let rows = try SQLText.texts(path, "SELECT CAST(json AS TEXT) FROM \(table)")
                #expect(!rows.isEmpty)
                for row in rows { try same(Data(row.utf8), form, .since1970) }
            }
            for (key, form) in [(StoreKey.hostGroups, forms[3]), (StoreKey.portGroups, forms[4]), (StoreKey.schedules, forms[5])] {
                let saved = try items(try await store.setting(key))
                #expect(!saved.isEmpty)
                for item in saved { try same(item, form, .since2001) }
            }
        }
        let backup = try #require(try JSONSerialization.jsonObject(with: Self.text(version, "backup.json")) as? [String: Any])
        for (key, form) in [("rules", forms[0]), ("groups", forms[1]), ("appGroups", forms[2]), ("profiles", forms[6]), ("blocklists", forms[7])] {
            for item in try #require(backup[key] as? [Any]) { try same(JSONSerialization.data(withJSONObject: item), form, .since1970) }
        }
    }
}
