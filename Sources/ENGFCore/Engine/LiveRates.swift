import ENGFRust
import Foundation

public struct RuleRate: Hashable, Sendable {
    public var up: Double
    public var down: Double
    public init(up: Double = 0, down: Double = 0) { self.up = up; self.down = down }
}

public final class LiveRates {
    private let rates = engf_live_rates_new()

    public init() {}
    deinit { engf_live_rates_free(rates) }

    public func tick(_ bytes: [String: RuleRate], seconds: Double, keepsHistory: Bool) -> Bool {
        let moved = bytes.map { EngfMoved(key: ConnectionKey.of($0.key), up: $0.value.up, down: $0.value.down) }
        return engf_live_rates_tick(rates, moved, moved.count, seconds, keepsHistory)
    }

    public var now: [UInt64: RuleRate] {
        Dictionary(read(engf_live_rates_now).map { ($0.key, RuleRate(up: $0.up, down: $0.down)) }, uniquingKeysWith: { first, _ in first })
    }

    public var history: [UInt64: [RuleRate]] {
        Dictionary(grouping: read(engf_live_rates_history), by: \.key).mapValues { $0.map { RuleRate(up: $0.up, down: $0.down) } }
    }

    private func read(_ ask: (OpaquePointer?, UnsafeMutablePointer<EngfMoved>?, Int) -> Int) -> [EngfMoved] {
        let count = ask(rates, nil, 0)
        return [EngfMoved](unsafeUninitializedCapacity: count) { $1 = min(count, ask(rates, $0.baseAddress, count)) }
    }
}
