import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Replacing the rules, and the next start") struct ReplaceImportStoreTests {
    private struct Shown: Equatable {
        var rules: Set<UUID>, groups: Set<UUID>, appGroups: Set<UUID>, hostGroups: Set<UUID>, portGroups: Set<UUID>, separators: Set<UUID>, schedules: Set<UUID>

        @MainActor init(_ m: AppModel) {
            rules = Set(m.rules.map(\.id)); groups = Set(m.groups.map(\.id)); appGroups = Set(m.appGroups.map(\.id))
            hostGroups = Set(m.hostGroups.map(\.id)); portGroups = Set(m.portGroups.map(\.id))
            separators = Set(m.ruleSeparators.map(\.id)); schedules = Set(m.schedules.map(\.id))
        }
    }

    private func model(_ url: URL) async throws -> AppModel {
        let m = AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator())
        await m.start()
        return m
    }

    private func afterRestart(_ url: URL) async throws -> Shown {
        let m = try await model(url), shown = Shown(m)
        await m.stop()
        return shown
    }

    @Test func nothingComesBackButWhatUndoBrings() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        let url = dir.appendingPathComponent("engf.sqlite")
        defer { try? FileManager.default.removeItem(at: dir) }

        let old = RuleGroup(name: "Old"), dropped = AppGroup(name: "Dropped"), named = AppGroup(name: "Named by the file"), session = AppGroup(name: "Session")
        let schedule = Schedule(name: "Work", weekdays: [], windows: [])
        let lists = [HostGroup(name: "Dropped"), HostGroup(name: "Named")], ports = [PortGroup(name: "Dropped", entries: ["22"]), PortGroup(name: "Named", entries: ["80"])]
        var temporary = Rule(action: .allow, condition: RuleCondition(app: .group(session.id)), groupID: old.id)
        temporary.lifetime = .untilQuit
        let own = Rule(action: .deny, condition: RuleCondition(app: .group(dropped.id)), groupID: old.id)
        let store = try Store(location: .file(url))
        try await store.save(groups: [old]); try await store.save(rules: [own]); try await store.save(appGroups: [dropped, named, session])
        let text: (any Encodable) throws -> String = { String(decoding: try JSONEncoder().encode($0), as: UTF8.self) }
        try await store.setSetting(StoreKey.hostGroups, text(lists)); try await store.setSetting(StoreKey.portGroups, text(ports))
        try await store.setSetting(StoreKey.schedules, text([schedule]))
        let raw = try SQLiteDatabase(path: url.path), unreadable = (0..<3).map { _ in UUID().uuidString }
        try raw.run("INSERT INTO app_groups (id, json) VALUES (?, ?)", [.text(unreadable[0]), .blob(Data("{}".utf8))])
        try raw.run("INSERT INTO rules (id, group_id, sort_order, enabled, json) VALUES (?, ?, 0, 1, ?)", [.text(unreadable[1]), .text(old.id.uuidString), .blob(Data("{}".utf8))])
        try raw.run("INSERT INTO rule_groups (id, sort_order, json) VALUES (?, 0, ?)", [.text(unreadable[2]), .blob(Data("{}".utf8))])

        let m = try await model(url)
        m.addSeparator(name: "Old", color: .red)
        m.addRule(temporary)
        await m.flushPersistence()
        let before = Shown(m)
        #expect(before.appGroups == [dropped.id, named.id, session.id] && before.hostGroups.isSuperset(of: lists.map(\.id)))

        let new = RuleGroup(name: "New"), added = AppGroup(name: "Added"), theirs = HostGroup(name: "Theirs"), section = RulesArchive.Separator(
            id: UUID(), name: "New", color: .blue, members: [], groups: [], excluded: [], isBelow: false, isOff: false, automatic: nil)
        let rule = Rule(action: .deny, condition: RuleCondition(app: .group(named.id), server: .group(lists[1].id), port: .group(ports[1].id)), groupID: new.id)
        let archive = RulesArchive(groups: [new], rules: [rule], appGroups: [added], hostGroups: [theirs], portGroups: [], separators: [section])
        try m.importRules(from: archive.encoded(), mode: .replace)
        await m.flushPersistence()

        let shown = Shown(m)
        #expect(shown.appGroups == [added.id, named.id] && shown.hostGroups == [theirs.id, lists[1].id] && shown.portGroups == [ports[1].id])
        #expect(shown.rules == [rule.id] && shown.groups == [new.id] && shown.separators == [section.id] && shown.schedules == [schedule.id])
        #expect(m.rules.flatMap(\.objectIDs).allSatisfy { shown.appGroups.union(shown.hostGroups).union(shown.portGroups).contains($0) })
        #expect(try await afterRestart(url) == shown)

        m.undoRuleChange()
        await m.flushPersistence()
        #expect(m.appGroups.map(\.id) == [dropped.id, named.id, session.id] && m.rules.contains { $0.id == own.id })
        let undone = Shown(m)
        #expect(try await afterRestart(url) == undone)
        await m.stop()

        for (table, id) in zip(["app_groups", "rules", "rule_groups"], unreadable) {
            let sql: StaticString = switch table {
            case "app_groups": "SELECT json FROM app_groups WHERE id = ?"
            case "rules": "SELECT json FROM rules WHERE id = ?"
            default: "SELECT json FROM rule_groups WHERE id = ?"
            }
            #expect(try raw.query(sql, [.text(id)]) { $0.data(0) } == [Data("{}".utf8)], "\(table)")
        }
    }
}
