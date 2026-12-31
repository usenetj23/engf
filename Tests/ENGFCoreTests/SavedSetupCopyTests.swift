import Foundation
import Testing
@testable import ENGFCore

@Suite struct SavedSetupCopyTests {
    private static let path = ProcessInfo.processInfo.environment["ENGF_SETUP_COPY"]

    static func report(on path: String, live: String = AccountHome.dataFolder.path) -> (isSame: Bool, lines: [String]) {
        if let problem = problem(with: path, live: live) { return (false, [problem]) }
        do {
            guard let found = try SetupComparison.read(path: path, isCopy: true) else { return (false, ["The copy changed while it was read."]) }
            return (found.isSame, ["setup read twice: \(found.summary)"] + found.places)
        } catch let error as SQLiteError {
            return (false, ["SQLite error \(error.code)"])
        } catch {
            return (false, ["\(type(of: error))"])
        }
    }

    static func problem(with path: String, live: String = AccountHome.dataFolder.path) -> String? {
        func resolved(_ path: String) -> String { URL(fileURLWithPath: path).resolvingSymlinksInPath().path.lowercased() }
        guard path.hasPrefix("/") else { return "The path has to start at the root." }
        if resolved(path).hasPrefix(resolved(live) + "/") { return "This is in the folder eNGF uses. Give the path of a copy elsewhere." }
        let attributes = try? FileManager.default.attributesOfItem(atPath: path)
        if attributes?[.type] as? FileAttributeType == .typeSymbolicLink { return "This is a link. Give the path of the copy itself." }
        for more in ["-wal", "-shm", "-journal"] where FileManager.default.fileExists(atPath: path + more) {
            return "There is a file \(more) beside it, so it is in use or no copy made with VACUUM INTO."
        }
        guard let file = FileHandle(forReadingAtPath: path) else { return "The file cannot be opened." }
        defer { try? file.close() }
        let header = (try? file.read(upToCount: 20)) ?? Data()
        guard header.count == 20, header.starts(with: Data("SQLite format 3\0".utf8)) else { return "This is no database." }
        return header[18] == 1 && header[19] == 1 ? nil : "It has a write-ahead log. Make the copy with VACUUM INTO."
    }

    @Test(.enabled(if: path != nil)) func aCopyReadsAlike() {
        let (isSame, lines) = Self.report(on: Self.path ?? "")
        print(lines.joined(separator: "\n"))
        if !isSame { Issue.record("Not the same, see the lines above.") }
    }

    @Test func itTellsKindsAndPlacesOnly() async throws {
        try await PublishedStoreTests.withStore("0.5.2") { store in
            let live = try #require(store.url)
            let folder = live.deletingLastPathComponent().appendingPathComponent("copy", isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let copy = folder.appendingPathComponent("copy.sqlite").path
            try await store.setSetting(StoreKey.appSettings, #"{"alertTimeout":"SECRET","showAlerts":false}"#)
            try await store.copyDatabase(to: URL(fileURLWithPath: copy))
            #expect(Self.report(on: copy).lines == ["setup read twice: same; not read: settings 1"])

            let deep = String(repeating: "[", count: 200) + String(repeating: "]", count: 200)
            try SQLText.run("""
                UPDATE rules SET json = '{"SECRET"' WHERE rowid = (SELECT rowid FROM rules ORDER BY group_id, sort_order, rowid LIMIT 1 OFFSET 1);
                UPDATE rule_groups SET json = CAST('{"SECRET":\(deep),' || substr(CAST(json AS TEXT), 2) AS BLOB)
                    WHERE rowid = (SELECT rowid FROM rule_groups ORDER BY sort_order, rowid LIMIT 1);
                """, in: copy)
            let (isSame, lines) = Self.report(on: copy)
            #expect(!isSame && !lines.joined().contains("SECRET"))
            #expect(lines.contains("ruleGroups not read at 0") && lines.contains("rules not read at 1"), "\(lines)")
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["copy.sqlite"])
        }
    }

    @Test func itRefusesWhatIsInUse() async throws {
        try await PublishedStoreTests.withStore("0.5.2") { store in
            let live = try #require(store.url), folder = live.deletingLastPathComponent()
            #expect(Self.report(on: live.path, live: folder.path).lines == ["This is in the folder eNGF uses. Give the path of a copy elsewhere."])
            let link = folder.deletingLastPathComponent().appendingPathComponent("engf-link-\(UUID().uuidString)")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: live)
            defer { try? FileManager.default.removeItem(at: link) }
            #expect(Self.report(on: link.path, live: folder.path).lines.first?.contains("folder eNGF uses") == true)
            #expect(Self.report(on: link.path).lines == ["This is a link. Give the path of the copy itself."])
            #expect(Self.report(on: live.path).lines.first?.contains("beside it") == true)
            #expect(Self.report(on: "engf.sqlite").lines == ["The path has to start at the root."])
            #expect(Self.report(on: "/nonexistent").lines == ["The file cannot be opened."])
        }
    }
}
