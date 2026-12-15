import Foundation
import Testing
@testable import ENGFCore

@Suite("OpenSnitch import") struct OpenSnitchImportTests {
    let group = UUID()

    func run(_ json: String) -> OpenSnitchImport.Result {
        OpenSnitchImport.convert([Data(json.utf8)], groupID: group)
    }

    func file(action: String = "deny", duration: String = "always", op: String, extra: String = "") -> String {
        "{\"name\":\"r\",\"enabled\":true,\"action\":\"\(action)\",\"duration\":\"\(duration)\"\(extra),\"operator\":\(op)}"
    }

    @Test func aSimpleHostRuleBecomesAHostRuleAwaitingReview() throws {
        let r = run(file(op: #"{"type":"simple","operand":"dest.host","data":"WWW-google-analytics.l.google.com","sensitive":false}"#))
        let rule = try #require(r.rules.first)
        #expect(rule.action == .deny && rule.condition.server == .host("www-google-analytics.l.google.com"))
        #expect(rule.isUnapproved && rule.groupID == group && rule.lifetime == .forever)
        #expect(r.skipped.isEmpty)
    }

    @Test func rejectIsADenyAndPrecedenceIsNotCarriedOver() throws {
        let r = run(file(action: "reject", op: #"{"type":"simple","operand":"dest.port","data":"23"}"#, extra: #","precedence":true"#))
        let rule = try #require(r.rules.first)
        #expect(rule.action == .deny && !rule.isPriority && rule.condition.port == .single(23))
    }

    @Test func aRuleThatMatchesEverythingIsNotImported() {
        let r = run(file(action: "allow", op: #"{"type":"simple","operand":"true","data":""}"#, extra: #","precedence":true"#))
        #expect(r.rules.isEmpty)
        #expect(r.skipped.first?.reason == "would match every application and every server")
    }

    @Test func aTrueOperandNarrowedByAPortStillImports() throws {
        let op = #"{"type":"list","operand":"list","list":[{"type":"simple","operand":"true","data":""},{"type":"simple","operand":"dest.port","data":"443"}]}"#
        let rule = try #require(run(file(action: "allow", op: op, extra: #","precedence":true"#)).rules.first)
        #expect(rule.condition.port == .single(443) && !rule.isPriority)
    }

    @Test func aHostPatternWithAnUnbalancedParenthesisIsNotImported() {
        let r = run(file(op: #"{"type":"regexp","operand":"dest.host","data":"a)|(b"}"#))
        #expect(r.rules.isEmpty && r.skipped.count == 1)
    }

    @Test func aListCombinesDistinctConditions() throws {
        let op = #"{"type":"list","operand":"list","list":[{"type":"simple","operand":"dest.ip","data":"1.1.0.1","list":null},{"type":"simple","operand":"dest.port","data":"23"},{"type":"simple","operand":"protocol","data":"TCP6"}]}"#
        let rule = try #require(run(file(op: op)).rules.first)
        #expect(rule.condition.server == .cidr(CIDR("1.1.0.1/32")!) && rule.condition.port == .single(23) && rule.condition.transport == .tcp)
    }

    @Test func aRegexpIsAnchoredByTheEngineSoItBecomesAContainsMatch() throws {
        let rule = try #require(run(file(op: #"{"type":"regexp","operand":"dest.host","data":"ads?\\."}"#)).rules.first)
        #expect(rule.condition.server == .regex(".*(?:ads?\\.).*"))
    }

    @Test func anInvalidRegexpIsSkippedNotImported() {
        let r = run(file(op: #"{"type":"regexp","operand":"dest.host","data":"(unclosed"}"#))
        #expect(r.rules.isEmpty && r.skipped.count == 1)
    }

    @Test(arguments: [
        #"{"type":"simple","operand":"process.path","data":"/usr/bin/telnet"}"#,
        #"{"type":"simple","operand":"user.id","data":"1000"}"#,
        #"{"type":"lists","operand":"lists.domains","data":"/etc/lists"}"#,
        #"{"type":"range","operand":"dest.port","data":"1000-2000"}"#,
        #"{"type":"simple","operand":"dest.network","data":"LAN"}"#,
        #"{"type":"simple","operand":"protocol","data":"SCTP"}"#,
    ])
    func whatAMacDoesNotHaveIsReportedNotGuessed(op: String) {
        let r = run(file(op: op))
        #expect(r.rules.isEmpty && r.skipped.count == 1 && r.skipped[0].name == "r")
    }

    @Test func twoConditionsOnTheSameFieldAreRefused() {
        let op = #"{"type":"list","operand":"list","list":[{"type":"simple","operand":"dest.host","data":"a.com"},{"type":"simple","operand":"dest.ip","data":"1.2.3.4"}]}"#
        #expect(run(file(op: op)).rules.isEmpty)
    }

    @Test func aTemporaryRuleIsSkipped() {
        let r = run(file(duration: "1h", op: #"{"type":"simple","operand":"dest.host","data":"a.com"}"#))
        #expect(r.rules.isEmpty && r.skipped.first?.reason.hasPrefix("temporary") == true)
    }

    @Test func anArrayAndSeveralFilesAreRead() {
        let one = file(op: #"{"type":"simple","operand":"dest.host","data":"a.com"}"#)
        let r = OpenSnitchImport.convert([Data("[\(one),\(one)]".utf8), Data(one.utf8)], groupID: group)
        #expect(r.rules.count == 3 && r.rules.map(\.sortOrder) == [0, 1, 2])
    }

    @Test func somethingThatIsNotARuleFileIsReported() {
        let r = OpenSnitchImport.convert([Data("{\"hello\":1}".utf8), Data("not json".utf8)], groupID: group)
        #expect(r.rules.isEmpty && r.skipped.count == 2)
    }
}
