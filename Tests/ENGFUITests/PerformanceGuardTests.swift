import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Performance guards") struct PerformanceGuardTests {
    @Test func graphDrawsOnlyTheBusiestHostsAndDevices() {
        let flows = (0..<400).flatMap { i in
            [T.flow(T.browser, host: "10.0.\(i / 250).\(i % 250 + 1)", ip: "10.0.\(i / 250).\(i % 250 + 1)", sent: UInt64(i + 1)),
             T.flow(T.slack, host: "h\(i).example", ip: "198.51.100.\(i % 250 + 1)", sent: UInt64(i + 1))]
        }
        for mode in GraphMode.allCases {
            let nodes = GraphScene.make(.init(data: GraphData(ConnectionSums(flows))), .init(mode: mode)).groups.flatMap(\.nodes)
            #expect(nodes.count <= 70, "\(mode)")
            #expect(nodes.contains { $0.title == (mode == .lan ? "10.0.1.150" : "h399.example") })
        }
    }

    @Test func manyRulesAreImportedAndChangedInOneGo() throws {
        let source = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        source.bootstrapDefaults()
        source.isLoaded = true
        let group = try #require(source.defaultGroup)
        source.rules += (0..<900).map { i in
            Rule(action: .allow, condition: RuleCondition(server: .host("h\(i).example.com")), groupID: group.id)
        }
        let file = try source.exportRulesJSON()

        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.setTopToBottom(true)
        let start = ContinuousClock.now
        try m.importRules(from: file, mode: .merge)
        let ids = m.rules.map(\.id)
        m.setRulesEnabled(ids, false)
        #expect(m.rules.count >= 900 && m.rules.allSatisfy { !$0.isEnabled })
        m.deleteRules(ids)
        #expect(m.rules.isEmpty && m.rule(id: ids.first) == nil)
        #expect(ContinuousClock.now - start < .seconds(20))
    }

    @Test func matchStatisticsDoNotCountAsARuleChange() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        let group = try #require(m.defaultGroup)
        m.addRule(Rule(action: .allow, condition: RuleCondition(), groupID: group.id))
        let revision = m.analysisRevision
        m.rules[0].matchCount += 1
        m.rules[0].lastMatchedAt = Date()
        #expect(m.analysisRevision == revision)
        m.rules[0].isEnabled.toggle()
        #expect(m.analysisRevision != revision)
    }
}
