import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule engine latency", .enabled(if: ProcessInfo.processInfo.environment["ENGF_PERF_TESTS"] == "1")) struct RuleEnginePerformanceTests {
    static let indexedP99Budget: Double = 20_000
    static let rulesPerRun = [300, 3000]

    private func percentiles(_ engine: RuleEngine, _ requests: [ConnectionRequest]) -> (p50: Double, p99: Double) {
        for request in requests.prefix(200) { _ = engine.evaluate(request, now: Fx.t0) }
        var micros: [Double] = []
        micros.reserveCapacity(requests.count * 3)
        for _ in 0..<3 {
            for request in requests {
                let start = DispatchTime.now().uptimeNanoseconds
                _ = engine.evaluate(request, now: Fx.t0)
                micros.append(Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000)
            }
        }
        micros.sort()
        return (micros[micros.count / 2], micros[Int(Double(micros.count - 1) * 0.99)])
    }

    @Test(arguments: rulesPerRun) func indexedDecisionStaysWithinBudget(rules: Int) {
        let configuration = RuleIndexFixture.configuration(rules: rules, seed: 5, topToBottom: false)
        let requests = RuleIndexFixture.requests(count: 2000, seed: 6)
        let scanned = percentiles(RuleEngine(configuration, reusing: nil, countryLookup: nil, usesIndex: false), requests)
        let indexed = percentiles(RuleEngine(configuration), requests)
        print("PERF rules=\(rules) scan p50=\(scanned.p50)us p99=\(scanned.p99)us indexed p50=\(indexed.p50)us p99=\(indexed.p99)us")
        #expect(indexed.p99 < Self.indexedP99Budget)
        #expect(indexed.p50 <= scanned.p50)
    }
}
