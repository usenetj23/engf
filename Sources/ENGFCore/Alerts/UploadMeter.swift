import Foundation

public struct UploadMeter: Sendable {
    public static let window: TimeInterval = 3600

    private struct Sample { let id: String, time: Date, bytes: UInt64 }
    private var samples: [Sample] = []
    private var counted: [String: UInt64] = [:]
    private var lastLook: Date?

    public init() {}

    public mutating func begin(with saved: [Connection], now: Date) {
        let cutoff = now.addingTimeInterval(-Self.window)
        for c in saved where c.direction == .outgoing && c.firstSeen < cutoff { counted[c.id] = c.bytesSent }
    }

    public mutating func observe(_ connections: [Connection], now: Date) -> [String: UInt64] {
        let cutoff = now.addingTimeInterval(-Self.window)
        let known = min(cutoff, lastLook ?? cutoff)
        lastLook = now
        samples.removeAll { $0.time < cutoff || $0.time > now }
        for c in connections where c.direction == .outgoing {
            let before = counted[c.id] ?? (c.firstSeen >= known ? 0 : c.bytesSent)
            let grown = c.bytesSent >= before ? c.bytesSent - before : c.bytesSent
            counted[c.id] = c.bytesSent
            if grown > 0 { samples.append(Sample(id: c.id, time: min(max(c.lastSeen, cutoff), now), bytes: grown)) }
        }
        return samples.reduce(into: [:]) { $0[$1.id, default: 0] += $1.bytes }
    }

    public mutating func forget(historyCount: Int, isKept: (String) -> Bool) {
        guard counted.count > historyCount else { return }
        counted = counted.filter { isKept($0.key) }
    }
}
