import Foundation
import Testing
@testable import ENGFCore

@Suite struct SavedSetupTrialTests {
    private static let path = ProcessInfo.processInfo.environment["ENGF_SETUP_TRIAL"]
    private static let seed = ProcessInfo.processInfo.environment["ENGF_SETUP_SEED"].flatMap(UInt64.init) ?? 1

    private static let rounds = ProcessInfo.processInfo.environment["ENGF_SETUP_ROUNDS"].flatMap(Int.init) ?? 21
    private static let kinds = ProcessInfo.processInfo.environment["ENGF_SETUP_KINDS"]

    static func kinds(_ names: String?) -> [SetupTrial.Kind]? {
        guard let names else { return SetupTrial.Kind.allCases }
        let found = names.split(separator: ",").map { SetupTrial.Kind(rawValue: String($0)) }
        return found.isEmpty || found.contains(nil) ? nil : found.compactMap(\.self)
    }

    @Test(.enabled(if: path != nil)) func aCopyIsSavedAlike() async {
        let writer = ProcessInfo.processInfo.environment["ENGF_SETUP_WRITER"].map(SetupTrial.Writer.init) ?? .library
        guard let kinds = Self.kinds(Self.kinds), let writer, Self.rounds > 0 else { Issue.record("No such kind or writer, or no rounds."); return }
        let (isSame, lines) = await SetupTrial.report(on: Self.path ?? "", seed: Self.seed, rounds: Self.rounds, kinds: kinds, writer: writer)
        print(lines.joined(separator: "\n"))
        if !isSame { Issue.record("Not the same, see the lines above.") }
    }

    @Test func everyKindOfSaveIsTried() async throws {
        try await PublishedStoreTests.withStore("0.5.2") { store in
            let folder = try #require(store.url).deletingLastPathComponent().appendingPathComponent("copy", isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let copy = folder.appendingPathComponent("copy.sqlite")
            try await store.copyDatabase(to: copy)
            let before = try Data(contentsOf: copy)
            let (isSame, lines) = await SetupTrial.report(on: copy.path, seed: 1, rounds: 3)
            #expect(isSame && lines.count == 2, "\(lines)")
            #expect(lines.first == "\(3 * SetupTrial.Kind.allCases.count) saves of \(SetupTrial.Kind.allCases.count) kinds, 21 openings: all as they should be")
            #expect(try Data(contentsOf: copy) == before)
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["copy.sqlite"])
            #expect(Self.kinds("appGroupSaved,appGroupRemoved") == [.appGroupSaved, .appGroupRemoved] && Self.kinds("appGroupSaved,x") == nil && Self.kinds("") == nil)
            for writer in [SetupTrial.Writer.library, .swift, .both] {
                let lines = await SetupTrial.report(on: copy.path, seed: 2, rounds: 6, kinds: [.appGroupSaved, .appGroupRemoved, .listImported, .listEntriesReplaced, .listSwitched, .listRemoved, .ruleAdded, .ruleChanged, .ruleRemoved, .groupSaved, .groupRemoved, .profileSaved, .profileRemoved], writer: writer).lines
                #expect(lines.first == "78 saves of 13 kinds, 21 openings: all as they should be", "\(writer)")
            }
            let link = folder.appendingPathComponent("link.sqlite")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: copy)
            #expect(await SetupTrial.report(on: link.path, seed: 1, rounds: 1).lines == ["This is a link. Give the path of the copy itself."])
            #expect(try Data(contentsOf: copy) == before)
            #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted() == ["copy.sqlite", "link.sqlite"])
            #expect(await SetupTrial.report(on: try #require(store.url).path, seed: 1).lines.first?.contains("beside it") == true)
        }
    }

    @Test func whatIsLostIsFound() async throws {
        for (sql, part) in [("UPDATE rules SET json = replace(CAST(json AS TEXT), '\"isEnabled\":true', '\"isEnabled\":false') WHERE id NOT IN (SELECT id FROM rules WHERE enabled = 0)", "rules"),
                            ("DELETE FROM blocklist_entries WHERE value = (SELECT MIN(value) FROM blocklist_entries)", "entries"), ("DELETE FROM profiles", "profiles"),
                            ("UPDATE settings SET value = '{}' WHERE key = 'appSettings'", "settings")] {
            try await PublishedStoreTests.withStore("0.5.2") { store in
                let trial = try await SetupTrial(on: store, random: RandomSetup(seed: 3))
                #expect(try await trial.differences(in: store).isEmpty)
                try SQLText.run(sql, in: try #require(store.url).path)
                let found = try await trial.differences(in: store)
                #expect(found.contains { $0.hasPrefix("\(part) not as saved") }, "\(part): \(found)")
            }
        }
    }
}
