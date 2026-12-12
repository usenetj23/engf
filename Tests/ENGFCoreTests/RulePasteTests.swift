import Foundation
import Testing
@testable import ENGFCore

@Suite("Pasted rules") struct RulePasteTests {
    private func parse(_ text: String) throws -> RulePaste.Content {
        try RulePaste.parse(text) { object in
            guard object["action"] as? String == "deny" else { throw RulePaste.Failure("unreadable") }
            return Rule(action: .deny, condition: RuleCondition(), groupID: UUID())
        }
    }

    @Test func oneObjectAndAListAreTheShortForm() throws {
        #expect(try parse(#"{"action":"deny"}"#).plainRules?.count == 1)
        #expect(try parse(#"[{"action":"deny"},{"action":"deny"}]"#).plainRules?.count == 2)
    }

    @Test(arguments: ["[]", "nonsense", #"["deny"]"#, #"[{"action":"deny"},{}]"#])
    func anythingUnreadableRefusesTheWholePaste(text: String) {
        #expect(throws: (any Error).self) { try parse(text) }
    }

    @Test func theFailureNamesTheRule() {
        #expect(throws: RulePaste.Failure("Rule 2: unreadable")) { try parse(#"[{"action":"deny"},{}]"#) }
    }

    @Test func typographicQuotesAreRead() throws {
        #expect(try parse("{\u{201C}action\u{201D}:\u{201C}deny\u{201D}}").rules.count == 1)
    }

    @Test func anExportWithoutReferencesStandsOnItsOwn() throws {
        let group = RuleGroup(name: "Mine")
        let rule = Rule(action: .deny, condition: RuleCondition(port: .single(25)), groupID: group.id)
        var archive = RulesArchive(groups: [group], rules: [rule])
        let plain = try parse(String(decoding: try archive.encoded(), as: UTF8.self)).plainRules
        #expect(plain?.map(\.condition) == [rule.condition])
        #expect(plain?.first?.groupID != group.id)
        archive.rules[0].condition.app = .group(UUID())
        #expect(try parse(String(decoding: try archive.encoded(), as: UTF8.self)).plainRules == nil)
    }
}
