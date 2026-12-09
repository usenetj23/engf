import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Network Monitor rebuild rate") struct MonitorRebuildRateTests {
    @Test(arguments: [(0, 1), (200, 1), (201, 4), (5_000, 4)])
    func aLongListIsRebuiltLessOften(rows: Int, factor: Int) {
        #expect(MonitorViewModel.interval(.seconds(1), shownRows: rows) == .seconds(factor))
    }

    @Test func aBurstOfRuleMatchesRebuildsTheRowsOnlyAFewTimes() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        let group = try #require(model.defaultGroup)
        let rule = try #require(model.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .host("a.example.com")),
                                                   groupID: group.id)))
        let vm = MonitorViewModel()
        vm.start(model: model)
        defer { vm.stop() }
        let before = vm.rebuildCount

        for _ in 0..<40 {
            model.countMatch(of: rule.id, at: Date())
            model.applyMatchCounts()
            try await Task.sleep(for: .milliseconds(5))
        }
        try await Task.sleep(for: .seconds(1.5))

        #expect(vm.rebuildCount > before)
        #expect(vm.rebuildCount - before <= 4)
    }
}
