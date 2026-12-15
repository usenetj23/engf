import Foundation

nonisolated struct FlowHistory: Equatable, Sendable {
    static let slotCount = 10
    static let slotSeconds: Double = 6

    private(set) var slots: [String: [RuleRate]] = [:]
    private var open: [String: RuleRate] = [:]
    private var openSeconds: Double = 0

    var isEmpty: Bool { slots.isEmpty && open.isEmpty && openSeconds == 0 }

    mutating func add(_ bytes: [String: RuleRate], seconds: Double) -> Bool {
        for (id, moved) in bytes {
            let sum = open[id]
            open[id] = RuleRate(up: (sum?.up ?? 0) + moved.up, down: (sum?.down ?? 0) + moved.down)
        }
        openSeconds += max(0, seconds)
        guard openSeconds >= Self.slotSeconds else { return false }
        close()
        return true
    }

    private mutating func close() {
        let seconds = openSeconds
        var next: [String: [RuleRate]] = [:]
        for id in Set(slots.keys).union(open.keys) {
            let moved = open[id] ?? RuleRate()
            var rates = slots[id] ?? Array(repeating: RuleRate(), count: Self.slotCount)
            rates.append(RuleRate(up: moved.up / seconds, down: moved.down / seconds))
            rates.removeFirst(rates.count - Self.slotCount)
            if rates.contains(where: { $0.up > 0 || $0.down > 0 }) { next[id] = rates }
        }
        slots = next
        open = [:]
        openSeconds = 0
    }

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
