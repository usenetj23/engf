import Foundation
import Testing
@testable import ENGFCore

@Suite("Regular expression servers") struct RegexServerTests {
    typealias F = Fx

    private func verdict(_ pattern: String, host: String?, action: RuleAction = .allow, extra: [Rule] = []) -> RuleAction {
        let rule = Rule(action: action, condition: RuleCondition(server: .regex(pattern)), createdAt: Date(), groupID: F.group.id)
        let engine = RuleEngine(rules: [rule] + extra, groups: [F.group], mode: .silentDeny)
        return engine.evaluate(ConnectionRequest(app: F.node, host: host, ip: "203.0.113.5", port: 443)).action
    }

    @Test func theWholeHostNameMustMatch() {
        #expect(verdict(#"cdn[0-9]+\.example\.com"#, host: "cdn42.example.com") == .allow)
        #expect(verdict(#"cdn[0-9]+\.example\.com"#, host: "evil-cdn42.example.com.attacker.net") == .deny)
        #expect(verdict(#"example"#, host: "example.com") == .deny)
    }

    @Test func caseDoesNotMatter() {
        #expect(verdict(#"CDN[0-9]+\.Example\.com"#, host: "cdn1.example.com") == .allow)
    }

    @Test func aConnectionWithoutANameNeverMatches() {
        #expect(verdict(#".*"#, host: nil) == .deny)
    }

    @Test func anInvalidPatternMatchesNothing() {
        #expect(verdict("(unclosed", host: "example.com") == .deny)
        #expect(!HostRegex.isValid("(unclosed"))
        #expect(HostRegex.isValid(#"a\.example\.com"#))
    }

    @Test func aPatternWithAnUnbalancedParenthesisCannotEscapeTheAnchors() {
        for pattern in [#"good\.com)|(?:x"#, "x)|(.*"] {
            #expect(!HostRegex.isValid(pattern))
            #expect(verdict(pattern, host: "evil.example.net") == .deny)
            #expect(!HostRegex(pattern).matches("evil.example.net"))
        }
    }

    @Test func aTooLongPatternIsRejected() {
        #expect(!HostRegex.isValid(String(repeating: "a", count: HostRegex.maxPatternLength + 1)))
    }

    @Test func aRunawayPatternIsStopped() {
        let host = String(repeating: "a", count: 60) + "!"
        let start = Date()
        #expect(verdict("(a+)+$", host: host) == .deny)
        #expect(Date().timeIntervalSince(start) < 2)
    }

    @Test func aRunawayMatchDeniesForADenyRuleAndAllowsNothing() {
        let host = String(repeating: "a", count: 60) + "!"
        let deny = Rule(action: .deny, condition: RuleCondition(server: .regex("(a+)+$")), createdAt: Date(), groupID: F.group.id)
        let open = RuleEngine(rules: [deny], groups: [F.group], mode: .silentAllow)
        #expect(open.evaluate(ConnectionRequest(app: F.node, host: host, ip: "203.0.113.5", port: 443)).action == .deny)
        #expect(!HostRegex("(a+)+$").matches(host))
        #expect(HostRegex("(a+)+$").matches(host, whenTimedOut: true))
    }

    @Test func aWrittenDomainBeatsARegex() {
        let domain = Rule(action: .deny, condition: RuleCondition(server: .domain("example.com")), createdAt: Date(), groupID: F.group.id)
        #expect(verdict(#".*\.example\.com"#, host: "a.example.com", action: .allow, extra: [domain]) == .deny)
    }

    @Test func aRegexBeatsAnyServer() {
        let any = Rule(action: .deny, condition: RuleCondition(server: .any), createdAt: Date(), groupID: F.group.id)
        #expect(verdict(#".*\.example\.com"#, host: "a.example.com", extra: [any]) == .allow)
        #expect(verdict(#".*\.example\.com"#, host: "other.org", extra: [any]) == .deny)
    }

    @Test func savesAndLoadsAndAnOlderBuildKeepsIt() throws {
        let data = try JSONEncoder().encode(ServerMatcher.regex(#"a\.b"#))
        #expect(try JSONDecoder().decode(ServerMatcher.self, from: data) == .regex(#"a\.b"#))
        #expect(ServerMatcher.regex("x").kindTitle == "Regex")
    }
}
