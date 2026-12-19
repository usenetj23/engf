import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor struct RuleExtrasTests {
    @Test func aPassRuleAddsTheServerAndApplicationToGroups() {
        let m = AppModel.preview
        let group = RuleGroup(name: "My Rules")
        m.groups = [group]
        m.profiles = []
        let hosts = m.addHostGroup(name: "Seen")
        let apps = m.addAppGroup(name: "Talkers")
        m.rules = [Rule(action: .pass, condition: RuleCondition(direction: .both), groupID: group.id,
                        extras: RuleExtras(hostGroupID: hosts.id, appGroupID: apps.id))]
        let app = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)
        let out = Connection(app: app, endpoint: Endpoint(host: "api.example.com", ip: "203.0.113.5", port: 443, transport: .tcp),
                             direction: .outgoing, verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: ""))
        m.runExtras(for: out)
        #expect(m.hostGroups.first?.entries == ["api.example.com"])
        #expect(m.appGroups.first?.contains(app) == true)
        let incoming = Connection(app: app, endpoint: Endpoint(host: "evil.example", ip: "198.51.100.9", port: 50000, transport: .tcp),
                                  direction: .incoming, verdict: out.verdict)
        m.runExtras(for: incoming)
        #expect(m.hostGroups.first?.entries == ["api.example.com", "198.51.100.9"])
    }

    @Test func runsThatNoLongerDecideAreForgottenAndTheTotalIsBounded() {
        let m = AppModel.preview, now = Date(timeIntervalSinceReferenceDate: 1_000_000)
        m.extraRuns = ["old": now.addingTimeInterval(-7_200), "recent": now.addingTimeInterval(-10)]
        m.pruneExtraRuns(now: now)
        #expect(m.extraRuns.keys.sorted() == ["recent"])
        let limit = AppModel.maximumExtraRuns
        m.extraRuns = Dictionary(uniqueKeysWithValues: (0..<limit).map { ("k\($0)", now.addingTimeInterval(-Double(limit - $0) / 10)) })
        m.pruneExtraRuns(now: now)
        #expect(m.extraRuns.count == limit - limit / 4)
        #expect(m.extraRuns["k0"] == nil && m.extraRuns["k\(limit - 1)"] != nil)
    }
}
