import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Connections with one stored key") struct ConnectionTwinTests {
    private let twins = ["lzb6d7mn25rwm.example.net", "jyizljesrif2j.example.net"].map { host in
        Connection(app: AppIdentity(name: "Tool", bundleID: "com.example.tool", path: "/tool", signing: CodeSigning(kind: .unsigned)),
                   endpoint: Endpoint(host: host, ip: "203.0.113.7", port: 443, transport: .tcp), bytesSent: 10, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
    }

    @Test func bothAreAddedUp() {
        #expect(Set(twins.map { FlowTraffic.key($0.id) }).count == 1 && Set(ConnectionList(twins).keys).count == 2)
        let totals = ConnectionTotals()
        totals.put(twins)
        #expect(totals.count == 2 && totals.byApplication().map(\.bytesSent) == [20])
        #expect(ConnectionSums(twins).by(.peer).count == 2)
        totals.remove(ids: [twins[0].id])
        #expect(totals.count == 1)
    }

    @Test func oneThatARuleDecidesDoesNotAnswerForTheOther() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        let group = try #require(m.defaultGroup)
        for (i, c) in twins.enumerated() {
            let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host(c.endpoint.host ?? "")), groupID: group.id)))
            #expect(m.undecidedIDs(among: ConnectionList(twins)) == [twins[1 - i].id])
            #expect(m.deleteRule(rule.id))
        }
    }

    @Test func theRateIsOfOne() {
        let rates = LiveRates()
        _ = rates.tick([twins[0].id: RuleRate(up: 3, down: 0)], seconds: 1, keepsHistory: false)
        #expect(rates.now.keys.map { $0 } == [ConnectionKey.of(twins[0].id)] && rates.now[ConnectionKey.of(twins[1].id)] == nil)
    }
}
