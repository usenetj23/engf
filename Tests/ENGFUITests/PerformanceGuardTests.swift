import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Performance guards") struct PerformanceGuardTests {
    @Test func graphDrawsOnlyTheBusiestLocalDevices() {
        let flows = (0..<200).map { i in
            T.flow(T.browser, host: "10.0.\(i / 250).\(i % 250 + 1)", ip: "10.0.\(i / 250).\(i % 250 + 1)", sent: UInt64(i + 1))
        }
        let nodes = TrafficGraphNode.make(from: flows)
        #expect(nodes.count == TrafficGraphNode.localLimit)
        #expect(nodes.filter { !$0.isLAN }.isEmpty)
        #expect(nodes.first?.id == "10.0.0.200")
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
