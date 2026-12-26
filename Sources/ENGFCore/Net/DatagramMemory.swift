import Foundation

public struct DatagramMemory<Destination: Hashable & Sendable>: Sendable {
    public enum Outcome: Sendable, Hashable {
        case refused
        case fallback
    }

    private let capacity: Int
    private let lifetime: TimeInterval
    private var entries: [Destination: (outcome: Outcome, since: Date)] = [:]

    public init(capacity: Int, lifetime: TimeInterval) {
        (self.capacity, self.lifetime) = (capacity, lifetime)
    }

    public var count: Int { entries.count }

    public func outcome(for destination: Destination, at now: Date) -> Outcome? {
        entries[destination].flatMap { isCurrent($0.since, at: now) ? $0.outcome : nil }
    }

    public mutating func note(_ outcome: Outcome, for destination: Destination, at now: Date) -> Bool {
        if entries[destination] == nil, entries.count >= capacity {
            entries = entries.filter { isCurrent($0.value.since, at: now) }
            guard entries.count < capacity else { return false }
        }
        entries[destination] = (outcome, now)
        return true
    }

    public mutating func forgetAll() { entries.removeAll() }

    private func isCurrent(_ since: Date, at now: Date) -> Bool { (0..<lifetime).contains(now.timeIntervalSince(since)) }
}
