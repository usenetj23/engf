import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite struct UnknownConditionTests {
    private static func rules(_ group: UUID) -> [Rule] {
        let server = RuleCondition(server: .host("a.example"))
        return [
            Rule(name: "allow", action: .allow, condition: server, groupID: group),
            Rule(name: "deny", action: .deny, condition: server, groupID: group),
            Rule(name: "both", action: .allow, condition: server, groupID: group, scheduleID: UUID(), scheduledAction: .deny),
        ]
    }

    private func model(in dir: URL) async throws -> (AppModel, Store) {
        let store = try Store(location: .file(dir.appendingPathComponent("engf.sqlite"))), group = RuleGroup(name: "G")
        try await store.save(groups: [group])
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        for rule in Self.rules(group.id) {
            let json = String(decoding: try encoder.encode(rule), as: UTF8.self).replacingOccurrences(of: #""condition":{"#, with: #""condition":{"later":{"x":1},"#)
            try #require(json.contains("later"))
            try await store.putAsSaved(rule, json: Data(json.utf8))
        }
        let model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.start()
        return (model, store)
    }

    private func inForce(_ model: AppModel, _ name: String) throws -> Rule { try #require(model.engineConfiguration.rules.first { $0.name == name }) }

    @Test func suchARuleOnlyHoldsBack() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-unknown-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let (model, store) = try await model(in: dir)
        let shown = try #require(model.rules.first { $0.name == "allow" })
        #expect(shown.isEnabled && shown.action == .allow && model.problem(of: shown) != nil)
        #expect(try !inForce(model, "allow").isEnabled)
        #expect(try inForce(model, "deny").isEnabled && inForce(model, "deny").action == .deny)
        #expect(try inForce(model, "both").action == .deny && inForce(model, "both").isEnabled)

        var edited = shown
        edited.notes = "n"
        try await store.save(rules: [edited])
        let saved = try await store.savedText(of: shown.id)
        #expect(saved.contains(#""later":{"x":1}"#) && saved.contains(#""notes":"n""#) && !saved.contains("hasUnknownCondition"))
        var copy = shown
        copy.id = UUID()
        try await store.save(rules: [copy])
        #expect(try await store.savedText(of: copy.id).contains("hasUnknownCondition"))
        #expect(try await store.loadConfiguration().rules.first { $0.id == copy.id }?.understood.isEnabled == false)
        await model.stop()
    }

    @Test func theFilterDoesTheSameWithWhatANewerAppSends() throws {
        var shipping = BlocklistShipping()
        let group = RuleGroup(name: "G")
        let sent = shipping.update(for: FilterConfiguration(rules: Self.rules(group.id).map { var rule = $0; (rule.scheduleID, rule.scheduledAction) = (nil, nil); return rule }, groups: [group]))
        let data = try #require(FilterIPC.encode(sent))
        #expect(try ConfigurationGate.decode(data).get().configuration.rules.map(\.isEnabled) == [true, true, true])
        let newer = String(decoding: data, as: UTF8.self).replacingOccurrences(of: #""condition":{"#, with: #""condition":{"later":1,"#)
        let taken = try ConfigurationGate.decode(Data(newer.utf8)).get().configuration.rules
        #expect(taken.map(\.isEnabled) == [false, true, false] && taken.allSatisfy { $0.hasUnknownCondition == true })
        let saved = String(decoding: try #require(FilterIPC.encode(FilterConfiguration(rules: Self.rules(group.id), groups: [group]))), as: UTF8.self)
        guard case .ready(let start) = SavedConfiguration.read(Data(saved.replacingOccurrences(of: #""condition":{"#, with: #""condition":{"later":1,"#).utf8)) else { Issue.record("not read"); return }
        #expect(start.rules.first { $0.name == "allow" }?.isEnabled == false && start.rules.first { $0.name == "deny" }?.isEnabled == true)
        let again = try JSONDecoder().decode([Rule].self, from: JSONEncoder().encode(taken))
        #expect(again.map(\.isEnabled) == [false, true, false])
    }

    @Test func endedRulesKeepTheMark() throws {
        let json = String(decoding: try JSONEncoder().encode(Self.rules(UUID())), as: UTF8.self)
        #expect(try Rule.savedList(json).allSatisfy { $0.hasUnknownCondition == nil })
        let later = json.replacingOccurrences(of: #""condition":{"#, with: #""condition":{"later":1,"#)
        #expect(try Rule.savedList(later).allSatisfy { $0.hasUnknownCondition == true })
        #expect(throws: (any Error).self) { try Rule.savedList("[1]") }
    }
}

private extension Store {
    func putAsSaved(_ rule: Rule, json: Data) throws {
        try rawDatabase.run("INSERT INTO rules (id, group_id, sort_order, enabled, json) VALUES (?, ?, ?, ?, ?)",
                   [.text(rule.id.uuidString), .text(rule.groupID.uuidString), .int(rule.sortOrder), .int(1), .blob(json)])
    }

    func savedText(of id: UUID) throws -> String {
        try rawDatabase.query("SELECT json FROM rules WHERE id = ?", [.text(id.uuidString)]) { String(decoding: $0.data(0), as: UTF8.self) }.first ?? ""
    }
}
