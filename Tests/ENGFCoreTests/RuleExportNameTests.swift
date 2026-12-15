import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule export file name") struct RuleExportNameTests {
    private let id = UUID(uuidString: "6F1C2B3A-0000-4000-8000-000000000001")!
    private let app = AppMatcher.developer(DeveloperRef(teamID: "ABCDE12345", name: "Chatco"))

    private func rule(name: String = "", notes: String = "") -> Rule {
        Rule(id: id, name: name, notes: notes, action: .deny, condition: RuleCondition(app: app), groupID: UUID())
    }

    @Test func oneRuleIsNamedByItsIdAndItsOwnName() {
        #expect(RuleExportName.fileName(for: [rule(name: "Block telemetry")]) == "eNGF Rule \(id.uuidString) Block telemetry.json")
    }

    @Test func withoutANameTheFirstLineOfTheNotesIsUsedAndTheApplicationNever() {
        #expect(RuleExportName.fileName(for: [rule(notes: "Ticket 42\nmore")]) == "eNGF Rule \(id.uuidString) Ticket 42.json")
        let bare = RuleExportName.fileName(for: [rule()])
        #expect(bare == "eNGF Rule \(id.uuidString).json")
        #expect(!bare.contains("Chatco"))
    }

    @Test func charactersAFileNameCannotHoldAreReplaced() {
        #expect(RuleExportName.fileName(for: [rule(name: "a/b:c\\d")]) == "eNGF Rule \(id.uuidString) a b c d.json")
        #expect(RuleExportName.fileName(for: [rule(name: "..hidden")]) == "eNGF Rule \(id.uuidString) hidden.json")
    }

    @Test func severalRulesAreCountedAndDated() {
        let date = ISO8601DateFormatter().date(from: "2026-12-13T10:00:00Z")!
        let name = RuleExportName.fileName(for: [rule(), rule()], now: date)
        #expect(name.hasPrefix("eNGF 2 Rules 2026-12-1") && name.hasSuffix(".json"))
    }

    @Test func rulesThatEndWithTheSessionAreNotCounted() {
        var temporary = rule(name: "Until quit")
        temporary.id = UUID()
        temporary.lifetime = .untilQuit
        #expect(RuleExportName.fileName(for: [rule(name: "Kept"), temporary]) == "eNGF Rule \(id.uuidString) Kept.json")
    }

    @Test func theNameStaysWithin255Bytes() {
        let name = RuleExportName.fileName(for: [rule(name: String(repeating: "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}", count: 80))])
        #expect(name.utf8.count <= 255)
        #expect(name.hasPrefix("eNGF Rule \(id.uuidString) \u{1F468}") && name.hasSuffix(".json"))
    }
}
