import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Undo for imports") struct UndoImportTests {
    private static let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.bootstrapDefaults()
        m.clock = { Self.start }
        m.isLoaded = true
        m.observeRuleChange()
        return m
    }

    private func add(_ m: AppModel, _ host: String, _ lifetime: RuleLifetime = .forever) throws -> Rule {
        let group = try #require(m.defaultGroup)
        return try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host(host)), lifetime: lifetime, groupID: group.id)))
    }

    private func file() throws -> (data: Data, rule: UUID, section: UUID, schedule: UUID) {
        let m = try model()
        let schedule = m.addSchedule(name: "File hours")
        var rule = try add(m, "file.example")
        rule.scheduleID = schedule.id
        m.updateRule(rule)
        let section = m.addSeparator(name: "File", color: .red)
        m.assign([rule.id], toSeparator: section.id)
        return (try m.exportRulesJSON(), rule.id, section.id, schedule.id)
    }

    @Test func anImportThatReplacesIsTakenBackAndDoneAgainWhole() throws {
        let file = try file(), m = try model()
        let own = try add(m, "own.example"), timed = try add(m, "timed.example", .until(Self.start.addingTimeInterval(600)))
        let section = m.addSeparator(name: "Own", color: .blue)
        m.assign([own.id], toSeparator: section.id)
        let hours = m.addSchedule(name: "Own hours")

        try m.importRules(from: file.data, mode: .replace)
        #expect(m.rule(id: own.id) == nil && m.rule(id: timed.id) == nil && m.rule(id: file.rule) != nil)
        #expect(m.ruleSeparators.map(\.id) == [file.section] && Set(m.schedules.map(\.id)).isSuperset(of: [hours.id, file.schedule]))

        m.undoRuleChange()
        #expect(m.rule(id: own.id) != nil && m.rule(id: timed.id)?.lifetime == timed.lifetime && m.rule(id: file.rule) == nil)
        #expect(m.ruleSeparators.map(\.id) == [section.id] && m.ruleSeparators.first?.members == [own.id])
        #expect(m.schedules.contains { $0.id == hours.id } && !m.schedules.contains { $0.id == file.schedule })

        m.redoRuleChange()
        #expect(m.rule(id: own.id) == nil && m.rule(id: timed.id) == nil && m.rule(id: file.rule)?.scheduleID == file.schedule)
        #expect(m.ruleSeparators.map(\.id) == [file.section] && m.schedules.contains { $0.id == file.schedule })
    }

    @Test func aTemporaryRuleThatEndedSinceTheImportStaysAway() throws {
        let file = try file(), m = try model()
        let own = try add(m, "own.example"), timed = try add(m, "timed.example", .until(Self.start.addingTimeInterval(600)))
        try m.importRules(from: file.data, mode: .replace)
        m.clock = { Self.start.addingTimeInterval(601) }
        m.undoRuleChange()
        #expect(m.rule(id: own.id) != nil && m.rule(id: timed.id) == nil)
    }

    @Test func aSectionMadeSinceTheImportStays() throws {
        let file = try file(), m = try model()
        _ = try add(m, "own.example")
        try m.importRules(from: file.data, mode: .merge)
        let later = m.addSeparator(name: "Later", color: .green)
        m.undoRuleChange()
        #expect(m.ruleSeparators.map(\.id) == [later.id] && m.rule(id: file.rule) == nil)
    }

    @Test func anImportAndItsUndoAreSavedWhole() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "engf-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appending(path: "engf.sqlite"), file = try file()
        func opened() async throws -> AppModel {
            let m = AppModel(store: try Store(location: .file(url)))
            await m.load()
            return m
        }
        let m = try await opened(), own = try add(m, "own.example")
        await m.flushPersistence()
        try m.importRules(from: file.data, mode: .replace)
        await m.flushPersistence()
        let after = try await opened()
        #expect(after.rules.map(\.id) == [file.rule] && after.ruleSeparators.map(\.id) == [file.section] && after.schedules.contains { $0.id == file.schedule })
        m.undoRuleChange()
        await m.flushPersistence()
        let before = try await opened()
        #expect(before.rule(id: own.id) != nil && before.rule(id: file.rule) == nil)
        #expect(before.ruleSeparators.isEmpty && !before.schedules.contains { $0.id == file.schedule })
        for model in [m, after, before] { await model.stop() }
    }
}
