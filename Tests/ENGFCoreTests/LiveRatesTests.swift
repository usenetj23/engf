import Foundation
import Testing
@testable import ENGFCore

private struct ReferenceRates {
    static let slotCount = 10
    private var recent: [(bytes: [UInt64: RuleRate], seconds: Double)] = []
    private(set) var slots: [UInt64: [RuleRate]] = [:]
    private var open: [UInt64: RuleRate] = [:]
    private var openSeconds: Double = 0

    var now: [UInt64: RuleRate] {
        let window = recent.reduce(0) { $0 + $1.seconds }
        var perFlow: [UInt64: RuleRate] = [:]
        for second in recent {
            for (id, moved) in second.bytes {
                let sum = perFlow[id]
                perFlow[id] = RuleRate(up: (sum?.up ?? 0) + moved.up / window, down: (sum?.down ?? 0) + moved.down / window)
            }
        }
        return perFlow
    }

    mutating func tick(_ bytes: [UInt64: RuleRate], seconds: Double, keepsHistory: Bool) -> Bool {
        recent.append((bytes, seconds))
        if recent.count > 3 { recent.removeFirst() }
        guard keepsHistory else {
            let had = !slots.isEmpty
            (slots, open, openSeconds) = ([:], [:], 0)
            return had
        }
        for (id, moved) in bytes {
            let sum = open[id]
            open[id] = RuleRate(up: (sum?.up ?? 0) + moved.up, down: (sum?.down ?? 0) + moved.down)
        }
        openSeconds += max(0, seconds)
        guard openSeconds >= 6 else { return false }
        var next: [UInt64: [RuleRate]] = [:]
        for id in Set(slots.keys).union(open.keys) {
            let moved = open[id] ?? RuleRate()
            var rates = slots[id] ?? Array(repeating: RuleRate(), count: Self.slotCount)
            rates.append(RuleRate(up: moved.up / openSeconds, down: moved.down / openSeconds))
            rates.removeFirst(rates.count - Self.slotCount)
            if rates.contains(where: { $0.up > 0 || $0.down > 0 }) { next[id] = rates }
        }
        (slots, open, openSeconds) = (next, [:], 0)
        return true
    }
}

@Suite("Live rates") struct LiveRatesTests {
    @Test("Random seconds give the same rates and the same minute as before, to the last bit", arguments: 0..<20 as Range<UInt64>)
    func sameAsBefore(seed: UInt64) {
        var random = SeededGenerator(seed), old = ReferenceRates(), closed = 0
        let new = LiveRates()
        for _ in 0..<400 {
            var bytes: [String: RuleRate] = [:]
            for _ in 0..<Int.random(in: 0...12, using: &random) {
                let amount: Double = [0, 1, 1_500, 3e9].randomElement(using: &random) ?? 0
                bytes["flow \(Int.random(in: 0..<40, using: &random))"] = RuleRate(up: amount * Double.random(in: 0...1, using: &random), down: amount)
            }
            let seconds: Double = [0.25, 1, 1.013, 4, 60].randomElement(using: &random) ?? 1
            let keeps = Int.random(in: 0..<50, using: &random) > 0
            let keyed = Dictionary(uniqueKeysWithValues: bytes.map { (ConnectionKey.of($0.key), $0.value) })
            let changed = old.tick(keyed, seconds: seconds, keepsHistory: keeps)
            #expect(new.tick(bytes, seconds: seconds, keepsHistory: keeps) == changed)
            #expect(new.now == old.now)
            #expect(new.history == old.slots)
            closed += changed ? 1 : 0
        }
        #expect(closed > 50)
    }
}
