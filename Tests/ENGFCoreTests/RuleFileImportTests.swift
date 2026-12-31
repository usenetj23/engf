import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule file import") struct RuleFileImportTests {

    static let fixture = #"""
    {"name":"test export","rules":[
      {"action":"allow","process":"identifier.APPLE/com.apple.icloud","remote-domains":["icloud.com","*.cdn.apple.com"],"ports":"443","protocol":"tcp"},
      {"action":"deny","process":"/Applications/LanScan.app","remote-addresses":["192.168.1.0/24","10.*.*.*","172.16.0.0-172.31.255.255"],"priority":true},
      {"action":"allow","process":"identifier.TEAMID/com.example.app","via":"path./opt/homebrew/bin/psql","remote-hosts":"ftp"},
      {"action":"allow","direction":"incoming","protocol":"icmp","remote":"local-net"},
      {"action":"allow","process":"identifier.APPLE/com.apple.airport.airportd","remote":"bpf"},
      {"action":"allow","process":"appGroup.macOS"},
      {"action":"ask","remote":"any"},
      {"action":"deny","remote":"list","remote-list":{"hostNames":["ads.example","track.example"],"domainNames":["spam.example"]}},
      {"action":"allow","remote":"list","remote-list":{"domainNames":["ok.example"]}},
      {"action":"allow","ports":"80,443","remote-domains":["example.com"]},
      {"action":"allow","process":"identifier.APPLE/com.apple.x","disabled":true,"remote":"any"}
    ]}
    """#.data(using: .utf8)!

    static func bundleID(of rule: Rule) -> String? {
        guard case .app(let ref) = rule.condition.app else { return nil }
        return ref.bundleID
    }

    @Test func aFileWithoutARuleLeftSaysWhy() {
        let error = #expect(throws: RuleFileImport.ImportError.self) {
            try RuleFileImport.parse(Data(#"{"rules":[{"action":"allow","ports":"0"},{"action":"allow","remote":"bpf"},{"action":"x"}]}"#.utf8))
        }
        let lines = error?.errorDescription?.split(separator: "\n").map(String.init) ?? []
        #expect(lines.count == 5 && lines.first == "The file contains no rules." && lines.last == "and 1 more")
        #expect(lines.dropFirst().first?.hasPrefix("Rule 1: ") == true)
    }

    @Test func parsesIdentifierAndPathProcesses() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        guard let apple = result.rules.first(where: { Self.bundleID(of: $0) == "com.apple.icloud" }) else {
            Issue.record("expected an icloud rule"); return
        }
        if case .app(let ref) = apple.condition.app {
            #expect(ref.bundleID == "com.apple.icloud")
            #expect(ref.teamID == nil)
            #expect(ref.identifyBy == .signature)
        } else { Issue.record("expected an app matcher") }
        #expect(apple.condition.port == .single(443))
        #expect(apple.condition.transport == .tcp)
        #expect(apple.action == .allow)

        guard let lan = result.rules.first(where: { $0.action == .deny }),
              case .app(let ref) = lan.condition.app else { Issue.record("expected a LanScan rule"); return }
        #expect(ref.path == "/Applications/LanScan.app")
        #expect(ref.identifyBy == .path)
        #expect(lan.isPriority)
    }

    @Test func theViaToolIsTheRulesAppAndTheProcessStartedIt() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        guard let rule = result.rules.first(where: {
            $0.condition.via?.teamID == "TEAMID"
        }) else { Issue.record("expected a rule started by the TEAMID app"); return }
        #expect(rule.condition.app == .app(AppRef(name: "psql", path: "/opt/homebrew/bin/psql", identifyBy: .path)))
        #expect(rule.condition.via == AppRef(name: "com.example.app", bundleID: "com.example.app",
                                             teamID: "TEAMID", identifyBy: .signature))
        #expect(rule.condition.server == .host("ftp"))
    }

    @Test func aViaRuleIsNeverWidened() throws {
        let file = #"""
        {"rules":[
          {"action":"allow","process":"appGroup.macOS","via":"/usr/bin/curl"},
          {"action":"allow","process":"any","via":"/usr/bin/curl"},
          {"action":"allow","via":"/usr/bin/nc"},
          {"action":"allow","process":"/usr/bin/ping","via":"/usr/bin/ping"}
        ]}
        """#.data(using: .utf8)!
        let result = try RuleFileImport.parse(file)
        #expect(result.skippedRules == 1)
        #expect(result.rules.compactMap { if case .app(let ref) = $0.condition.app { ref.path } else { nil } } == ["/usr/bin/curl", "/usr/bin/nc", "/usr/bin/ping"])
        #expect(result.rules.allSatisfy { $0.condition.via == nil })
    }

    @Test func domainListsExpandToOneRulePerDomainAndWildcardsLoseTheirPrefix() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let appleRules = result.rules.filter { Self.bundleID(of: $0) == "com.apple.icloud" }
        #expect(appleRules.count == 2)
        #expect(appleRules.contains { $0.condition.server == .domain("icloud.com") })
        #expect(appleRules.contains { $0.condition.server == .domain("cdn.apple.com") })
    }

    @Test func addressWildcardsAndRangesBecomeCIDRMatchers() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let denyRules = result.rules.filter { $0.action == .deny }
        #expect(denyRules.count == 3)
        var ranges: [CIDR] = []
        for rule in denyRules {
            guard case .cidr(let cidr) = rule.condition.server else { Issue.record("expected CIDR matchers"); return }
            ranges.append(cidr)
        }
        #expect(ranges.contains(CIDR("192.168.1.0/24")!))
        #expect(ranges.contains(CIDR("10.0.0.0/8")!))
        #expect(ranges.contains(CIDR("172.16.0.0/12")!))
        #expect(ranges.allSatisfy { !$0.contains(IPAddress("192.168.2.1")!) })
        #expect(ranges.allSatisfy { !$0.contains(IPAddress("172.32.0.1")!) })
    }

    @Test func everyWildcardPositionAndCommaJoinedFamilySurvives() throws {
        let json = #"{"name":"t","rules":[{"action":"allow","process":"/usr/bin/probe","remote-addresses":"1.1.4.*, 10.87.*.*, 172.22.0.*, 192.168.0.0-192.168.1.255, 0.*.*.*, *.*.*.*"}]}"#.data(using: .utf8)!
        let result = try RuleFileImport.parse(json)
        var got: [CIDR] = []
        for rule in result.rules {
            guard case .cidr(let cidr) = rule.condition.server else { Issue.record("expected CIDR matchers"); return }
            got.append(cidr)
        }
        #expect(got.contains(CIDR("1.1.4.0/24")!))
        #expect(got.contains(CIDR("10.87.0.0/16")!))
        #expect(got.contains(CIDR("172.22.0.0/24")!))
        #expect(got.contains(CIDR("192.168.0.0/23")!))
        #expect(got.contains(CIDR("0.0.0.0/8")!))
        #expect(got.contains(CIDR("0.0.0.0/0")!))
        #expect(!result.warnings.contains { $0.contains("wildcard") || $0.contains("address") })
    }

    @Test func priorityOverrideStringAndUnknownValuesAreHandled() throws {
        let json = #"{"name":"t","rules":[{"action":"deny","priority":"override","process":"/Applications/A.app","remote":"any"},{"action":"deny","priority":"strange","process":"/Applications/B.app","remote":"any"},{"action":"deny","priority":true,"process":"/Applications/C.app","remote":"any"}]}"#.data(using: .utf8)!
        let result = try RuleFileImport.parse(json)
        func path(of rule: Rule) -> String? {
            guard case .app(let ref) = rule.condition.app else { return nil }
            return ref.path
        }
        #expect(result.rules.first { path(of: $0) == "/Applications/A.app" }?.isPriority == true)
        #expect(result.rules.first { path(of: $0) == "/Applications/B.app" }?.isPriority == false)
        #expect(result.rules.first { path(of: $0) == "/Applications/C.app" }?.isPriority == true)
        #expect(result.warnings.contains { $0.contains("unknown priority value 'strange'") })
    }

    @Test func localNetBecomesOneLocalNetworkRule() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let icmpRules = result.rules.filter {
            $0.condition.transport == .icmp && $0.condition.direction == .incoming
        }
        #expect(icmpRules.map(\.condition.server) == [.network(.localNetwork)])
        #expect(icmpRules.allSatisfy { $0.action == .allow })
    }

    @Test func bpfAndAppGroupRulesAreSkippedNotWidened() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        #expect(!result.rules.contains {
            $0.action == .allow && $0.condition.app == .any && $0.condition.server == .any
        })
        #expect(result.rules.contains { $0.action == .ask })
        #expect(result.skippedRules == 3)
        #expect(result.warnings.contains { $0.lowercased().contains("bpf") })
        #expect(result.warnings.contains { $0.contains("app group") })
        #expect(result.warnings.contains { $0.contains("no blocklist counterpart") })
    }

    @Test func listRulesBecomeBlocklistsOnlyWhenDenying() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        #expect(result.blocklists.count == 1)
        let list = result.blocklists[0]
        #expect(list.name == "test export (list 8)")
        #expect(list.entries.contains { $0.kind == .host && $0.value == "ads.example" })
        #expect(list.entries.contains { $0.kind == .host && $0.value == "track.example" })
        #expect(list.entries.contains { $0.kind == .domain && $0.value == "*.spam.example" })
        #expect(!list.entries.contains { $0.value.contains("ok.example") })
    }

    @Test func commaPortsExpandPerPortAndDisabledIsPreserved() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        let exampleRules = result.rules.filter {
            if case .domain("example.com") = $0.condition.server { return true }
            return false
        }
        #expect(exampleRules.count == 2)
        #expect(exampleRules.contains { $0.condition.port == .single(80) })
        #expect(exampleRules.contains { $0.condition.port == .single(443) })
        let disabled = result.rules.first { Self.bundleID(of: $0) == "com.apple.x" }
        #expect(disabled?.isEnabled == false)
    }

    @Test func groupIsNamedAfterTheFile() throws {
        let result = try RuleFileImport.parse(Self.fixture)
        #expect(result.group.name == "test export")
        #expect(result.group.color == .purple)
    }

    @Test func detectionRejectsENGFArchivesAndGarbage() throws {
        #expect(RuleFileImport.looksLikeRuleFile(Self.fixture))
        let archive = #"{"version":1,"groups":[],"rules":[]}"#.data(using: .utf8)!
        #expect(!RuleFileImport.looksLikeRuleFile(archive))
        #expect(!RuleFileImport.looksLikeRuleFile(Data("not json".utf8)))
        #expect(!RuleFileImport.looksLikeRuleFile(Data()))
    }

    @Test func emptyAndUnreadableFilesThrow() {
        #expect(throws: RuleFileImport.ImportError.self) {
            _ = try RuleFileImport.parse(Data())
        }
        #expect(throws: RuleFileImport.ImportError.self) {
            _ = try RuleFileImport.parse(#"{"name":"x","rules":[]}"#.data(using: .utf8)!)
        }
        #expect(throws: RuleFileImport.ImportError.self) {
            _ = try RuleFileImport.parse(Data("[]".utf8))
        }
    }

    @Test func sizeGuardMatchesBlocklistLimits() {
        #expect(RuleFileImport.maxBytes == BlocklistParser.maxBytes)
    }

    @Test func malformedFieldsAreSkippedNotWidened() throws {
        let file = #"""
        {"name":"t","rules":[
          {"action":"allow","process":123,"remote-domains":["mal.example"]},
          {"action":"allow","process":"/Applications/Safari.app","remote":456},
          {"action":"allow","protocol":"bogus","remote-domains":["mal3.example"]},
          {"action":"allow","process":"/Applications/Safari.app","remote-domains":["ok.example"]}
        ]}
        """#.data(using: .utf8)!
        let result = try RuleFileImport.parse(file)
        #expect(result.skippedRules == 3)
        #expect(result.rules.count == 1)
        #expect(!result.rules.contains { $0.condition.app == .any })
        #expect(!result.rules.contains { $0.condition.server == .any })
        #expect(result.rules.first?.condition.server == .domain("ok.example"))
    }
}