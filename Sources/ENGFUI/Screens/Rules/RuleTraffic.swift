import Foundation

public nonisolated struct RuleRate: Hashable, Sendable {
    public var up: Double
    public var down: Double
    public init(up: Double = 0, down: Double = 0) { self.up = up; self.down = down }
}

public struct RuleTraffic: Hashable, Sendable {
    public var sent: UInt64 = 0
    public var received: UInt64 = 0
    public var connections: Int = 0
    public var flows: Int = 0
    public var lastSeen: Date = .distantPast
    public var rateUp: Double = 0
    public var rateDown: Double = 0
    public var isActive: Bool { flows > 0 }
}
