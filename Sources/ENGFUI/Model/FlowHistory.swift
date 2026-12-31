import ENGFCore
import Foundation

nonisolated enum FlowHistory {
    static let slotCount = 10
    static let slotSeconds: Double = 6

    static func sum(_ histories: [[RuleRate]]) -> [RuleRate] {
        let filled = histories.filter { !$0.isEmpty }
        guard !filled.isEmpty else { return [] }
        return (0..<slotCount).map { i in
            filled.reduce(RuleRate()) { sum, rates in
                i < rates.count ? RuleRate(up: sum.up + rates[i].up, down: sum.down + rates[i].down) : sum
            }
        }
    }

    static func bytes(_ history: [RuleRate]) -> RuleRate {
        history.reduce(RuleRate()) { RuleRate(up: $0.up + $1.up * slotSeconds, down: $0.down + $1.down * slotSeconds) }
    }
}
