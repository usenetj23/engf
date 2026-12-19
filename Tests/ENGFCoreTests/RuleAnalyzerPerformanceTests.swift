import Foundation
import Testing
@testable import ENGFCore

@Suite("Tidy Up analysis time", .enabled(if: ProcessInfo.processInfo.environment["ENGF_PERF_TESTS"] == "1")) struct RuleAnalyzerPerformanceTests {
    static let budgetMillis: Double = 2_000

    @Test(arguments: [300, 3000]) func analysisStaysWithinBudget(rules: Int) {
        let configuration = RuleIndexFixture.configuration(rules: rules, seed: 5, topToBottom: false)
        let blocked = BlocklistIndex(lists: configuration.blocklists)
        func run() -> (millis: Double, found: Int) {
            let start = DispatchTime.now().uptimeNanoseconds
            let found = RuleAnalyzer.suggestions(rules: configuration.rules, groups: configuration.groups, blocked: blocked, now: Fx.t0,
                                                 appInstalled: { _ in true }, codeHashes: { _ in nil },
                                                 appGroups: configuration.appGroups).count
            return (Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000, found)
        }
        _ = run()
        let runs = (0..<3).map { _ in run() }
        let best = runs.map(\.millis).min() ?? 0
        print("PERF tidy-up rules=\(rules) best=\(best)ms runs=\(runs.map(\.millis)) findings=\(runs.first?.found ?? 0)")
        #expect(best < Self.budgetMillis)
    }
}
