import Foundation
import Testing
@testable import ENGFCore

struct VersionedPathTests {
    private static let old = "/opt/homebrew/Cellar/node/22.1.0/bin/node"
    private static let pattern = "/opt/homebrew/Cellar/node/*/bin/node"

    private func app(_ path: String) -> AppIdentity {
        AppIdentity(name: "node", path: path, signing: CodeSigning(kind: .developerID, teamID: "TEAM000001"))
    }

    private func ref(_ path: String, pin: String? = nil) -> AppRef {
        AppRef(name: "node", teamID: "TEAM000001", path: path, identifyBy: .path, pinnedHash: pin)
    }

    @Test func onlyVersionFoldersBecomeAWildcard() {
        #expect(VersionedPath.pattern(for: Self.old) == Self.pattern)
        #expect(VersionedPath.pattern(for: "/Users/a/.nvm/versions/node/v20.3.1/bin/node") == "/Users/a/.nvm/versions/node/*/bin/node")
        #expect(VersionedPath.pattern(for: "/opt/homebrew/Cellar/python@3.13/3.13.1_1/bin/python3.13")
                == "/opt/homebrew/Cellar/python@3.13/*/bin/python3.13")
        #expect(VersionedPath.pattern(for: "/usr/local/bin/7") == nil)
        #expect(VersionedPath.pattern(for: "/usr/bin/curl") == nil)
    }

    @Test func aWildcardRuleMatchesOtherVersionsAndNothingElse() {
        let rule = ref(Self.pattern)
        #expect(rule.matches(app(Self.old)))
        #expect(rule.matches(app("/opt/homebrew/Cellar/node/23.0.0/bin/node")))
        for other in ["/opt/homebrew/Cellar/node/evil/bin/node", "/opt/homebrew/Cellar/node/22.1.0/bin/npm",
                      "/opt/homebrew/Cellar/node/22.1.0/x/bin/node", "/opt/homebrew/Cellar/deno/1.0.0/bin/node", Self.pattern] {
            #expect(!rule.matches(app(other)), "\(other)")
        }
        #expect(!ref(Self.pattern, pin: "abc").matches(app(Self.old)))
        #expect(!ref(Self.old).matches(app("/opt/homebrew/Cellar/node/23.0.0/bin/node")))
    }

    @Test func theEngineFindsAWildcardRuleThroughItsIndex() {
        let group = RuleGroup(name: "g")
        let rule = Rule(action: .allow, condition: RuleCondition(app: .app(ref(Self.pattern))), groupID: group.id)
        let request = ConnectionRequest(app: app("/opt/homebrew/Cellar/node/23.0.0/bin/node"), host: nil, ip: "203.0.113.1", port: 443)
        #expect(RuleEngine(rules: [rule], groups: [group], blocklists: [], appGroups: []).evaluate(request).matchedRuleID == rule.id)
    }

    @Test func aWildcardRuleCoversOneVersionButNotTheOtherWayRound() {
        func rule(_ path: String) -> Rule { Rule(action: .deny, condition: RuleCondition(app: .app(ref(path))), groupID: UUID()) }
        #expect(RuleAnalyzer.includes(rule(Self.pattern), rule(Self.old)))
        #expect(!RuleAnalyzer.includes(rule(Self.old), rule(Self.pattern)))
    }

    @Test func installedWhileSomeVersionIsThere() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let bin = root.appendingPathComponent("node/2.0.0/bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let pattern = root.path + "/node/*/bin/node"
        #expect(!VersionedPath.exists(pattern))
        try Data().write(to: bin.appendingPathComponent("node"))
        #expect(VersionedPath.exists(pattern))
    }
}

struct VersionedPathTrustTests {
    private static let pattern = "/opt/tools/*/bin/tool"
    private static let path = "/opt/tools/2.0.0/bin/tool"

    private func verdict(_ action: RuleAction, team: String?, running signing: CodeSigning) -> Bool {
        let group = RuleGroup(name: "g")
        let ref = AppRef(name: "tool", teamID: team, path: Self.pattern, identifyBy: .path)
        let rule = Rule(action: action, condition: RuleCondition(app: .app(ref)), groupID: group.id)
        let request = ConnectionRequest(app: AppIdentity(name: "tool", path: Self.path, signing: signing), host: nil,
                                        ip: "203.0.113.1", port: 443)
        return RuleEngine(rules: [rule], groups: [group], blocklists: [], appGroups: []).evaluate(request).matchedRuleID == rule.id
    }

    private let signed = CodeSigning(kind: .developerID, teamID: "TEAM000001")

    @Test func allowNeedsTheSameDeveloper() {
        #expect(verdict(.allow, team: "TEAM000001", running: signed))
        #expect(!verdict(.allow, team: "TEAM000001", running: CodeSigning(kind: .developerID, teamID: "OTHER00002")))
        #expect(!verdict(.allow, team: "TEAM000001", running: .adHoc))
        #expect(!verdict(.allow, team: nil, running: .adHoc))
        #expect(!verdict(.allow, team: nil, running: signed))
    }

    @Test func denyAndAskHoldForWhateverIsThere() {
        #expect(verdict(.deny, team: "TEAM000001", running: .adHoc))
        #expect(verdict(.deny, team: nil, running: .adHoc))
        #expect(verdict(.ask, team: nil, running: .adHoc))
    }
}

struct VersionNamedProgramTests {
    private static let path = "/Users/a/.local/share/claude/versions/2.1.341"
    private static let pattern = "/Users/a/.local/share/claude/versions/*"

    private func app(_ path: String, _ signing: CodeSigning) -> AppIdentity { AppIdentity(name: "claude", path: path, signing: signing) }

    @Test func aFullVersionAsTheFileNameBecomesTheWildcard() {
        #expect(VersionedPath.pattern(for: Self.path) == Self.pattern)
        #expect(VersionedPath.isPattern(Self.pattern))
        #expect(VersionedPath.pattern(for: "/usr/local/bin/7") == nil)
        #expect(VersionedPath.pattern(for: "/usr/local/bin/3.14") == nil)
    }

    @Test func allowingFollowsTheDeveloperToTheNextVersionOnly() {
        let ref = AppRef(name: "claude", teamID: "TEAM000001", path: Self.pattern, identifyBy: .path)
        let signed = CodeSigning(kind: .developerID, teamID: "TEAM000001")
        let next = "/Users/a/.local/share/claude/versions/2.2.0"
        #expect(ref.matches(app(next, signed)))
        #expect(!ref.matches(app(next, .adHoc)))
        #expect(!ref.matches(app("/Users/a/.local/share/claude/versions/evil", signed)))
        #expect(!ref.matches(app("/Users/a/.local/share/claude/2.2.0", signed)))
    }

    @Test func itIsNamedAfterItsFolderNotItsNumber() {
        #expect(VersionedPath.programName(Self.path) == "claude")
        #expect(VersionedPath.programName(Self.pattern) == "claude")
        #expect(VersionedPath.programName("/opt/homebrew/Cellar/node/22.1.0/bin/node") == nil)
        #expect(VersionedPath.programName("/opt/things/2.1.341") == nil)
    }
}
