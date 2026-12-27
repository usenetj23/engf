import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rules questions") struct RulesQuestionsTests {
    private static let ruleFile = #"""
    {"name":"import test","rules":[
      {"action":"allow","process":"identifier.APPLE/com.apple.icloud","remote-domains":["icloud.com"],"ports":"443"},
      {"action":"deny","remote":"list","remote-list":{"hostNames":["ads.example"],"domainNames":["spam.example"]}}
    ]}
    """#.data(using: .utf8)!

    @Test func archiveSummaryCountsRulesAndGroups() {
        let one = PendingImport(data: Data(), fileName: "a.json", ruleCount: 1, groupCount: 1)
        #expect(one.summary == "The file has 1 rule in 1 group. Merging keeps your rules and adds the ones you don’t have yet. "
            + "Replacing deletes every current rule and group first, and takes the file’s separators and rule evaluation.")
        let many = PendingImport(data: Data(), fileName: "a.json", ruleCount: 3, groupCount: 2)
        #expect(many.summary.hasPrefix("The file has 3 rules in 2 groups. "))
    }

    @Test func ruleFileSummaryNamesItsBlocklistsAndCountsAllowAndPriority() throws {
        let item = PendingImport.ruleFile(try RuleFileImport.parse(Self.ruleFile), data: Self.ruleFile, named: "x.lsrules")
        #expect(item.summary == "Rule file: \(item.ruleCount) \(item.ruleCount == 1 ? "rule" : "rules") in one group (1 allow, 0 priority), plus 1 blocklist distilled from its list rules. Rules you already have are skipped.")
        var bare = item
        bare.blocklistCount = 0
        #expect(bare.summary == "Rule file: \(item.ruleCount) \(item.ruleCount == 1 ? "rule" : "rules") in one group (1 allow, 0 priority). Rules you already have are skipped.")
    }

    @Test func deleteButtonSaysHowMany() {
        #expect(RulesScreen.DeleteRequest(ids: [UUID()]).confirmTitle == "Delete Rule")
        #expect(RulesScreen.DeleteRequest(ids: [UUID(), UUID()]).confirmTitle == "Delete 2 Rules")
    }

    @Test func separatorPromptTitles() {
        #expect(SeparatorPrompt.new(members: []).title == "New Separator")
    }
}
