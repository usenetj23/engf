import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Skipped rows at load") struct SkippedRowsTests {
    private struct Setup {
        let dir: URL, url: URL, raw: SQLiteDatabase
        let group: RuleGroup, rule: Rule, work: Profile
        let brokenRule: String, brokenProfile: String
    }

    private static func setup(readableProfile: Bool = true) async throws -> Setup {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        let url = dir.appendingPathComponent("engf.sqlite")
        let group = RuleGroup(name: "My Rules")
        let rule = Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: group.id)
        let work = Profile(name: "Work", isFallback: false, sortOrder: 1)
        let brokenRule = UUID().uuidString, brokenProfile = UUID().uuidString
        do {
            let store = try Store(location: .file(url))
            try await store.save(groups: [group])
            try await store.save(rules: [rule])
            if readableProfile { try await store.save(profiles: [work]) }
            try await store.setSetting(StoreKey.activeProfileID, brokenProfile)
            try await store.setSetting(StoreKey.evaluationOrder, "[\"\(brokenRule)\",\"\(rule.id.uuidString)\"]")
        }
        let raw = try SQLiteDatabase(path: url.path)
        _ = try raw.run("INSERT INTO rules (id, group_id, sort_order, enabled, json) VALUES (?, ?, 0, 1, ?)",
                        [.text(brokenRule), .text(group.id.uuidString), .blob(Data("not json".utf8))])
        _ = try raw.run("INSERT INTO profiles (id, sort_order, json) VALUES (?, 0, ?)", [.text(brokenProfile), .blob(Data("not json".utf8))])
        return Setup(dir: dir, url: url, raw: raw, group: group, rule: rule, work: work, brokenRule: brokenRule, brokenProfile: brokenProfile)
    }

    @Test func standInsAreNotSavedAndTheOrderKeepsSkippedRules() async throws {
        let s = try await Self.setup()
        defer { try? FileManager.default.removeItem(at: s.dir) }
        let model = AppModel(store: try Store(location: .file(s.url)), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.activeProfileID == s.work.id && model.profiles.first?.isFallback == true, "in memory, Work stands in")
        #expect(model.evaluationOrder?.map(\.uuidString).contains(s.brokenRule) == true)
        await model.flushPersistence()

        #expect(try s.raw.query("SELECT value FROM settings WHERE key = ?", [.text(StoreKey.activeProfileID)]) { $0.text(0) } == [s.brokenProfile])
        let work = try s.raw.query("SELECT json FROM profiles WHERE id = ?", [.text(s.work.id.uuidString)]) { try JSONDecoder().decode(Profile.self, from: $0.data(0)) }
        #expect(work.first?.isFallback == false, "no second fallback")
        let order = try s.raw.query("SELECT value FROM settings WHERE key = ?", [.text(StoreKey.evaluationOrder)]) { $0.text(0) }
        #expect(order.first?.contains(s.brokenRule) == true)
        await model.stop()
    }

    @Test func noDefaultProfileIsSavedWhenNoProfileCanBeRead() async throws {
        let s = try await Self.setup(readableProfile: false)
        defer { try? FileManager.default.removeItem(at: s.dir) }
        let model = AppModel(store: try Store(location: .file(s.url)), evaluator: RuleEngineEvaluator())
        await model.start()
        #expect(model.profiles.count == 1)
        await model.flushPersistence()
        #expect(try s.raw.query("SELECT id FROM profiles", []) { $0.text(0) } == [s.brokenProfile])
        await model.stop()
    }

    @Test func noDailyBackupWhileRowsAreSkipped() async throws {
        let s = try await Self.setup()
        defer { try? FileManager.default.removeItem(at: s.dir) }
        let model = AppModel(store: try Store(location: .file(s.url)), evaluator: RuleEngineEvaluator())
        await model.start()
        model.settings.keepDailyBackups = true
        model.dailyBackupDay = nil
        model.keepDailyBackupIfDue(now: Date())
        await model.dailyBackupTask?.value
        let folder = try #require(model.dailyBackupsFolder)
        let copies = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        #expect(copies == ["before-0.6.0.sqlite"], "only the copy before the first write")
        await model.stop()
    }
}
