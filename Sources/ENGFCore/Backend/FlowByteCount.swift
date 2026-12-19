import Foundation

public struct FlowByteCount: Sendable, Equatable {
    public var received: UInt64
    public var sent: UInt64

    public init(received: UInt64 = 0, sent: UInt64 = 0) {
        self.received = received
        self.sent = sent
    }

    public func step(reportedReceived: UInt64, reportedSent: UInt64) -> (added: FlowByteCount, next: FlowByteCount) {
        let next = FlowByteCount(received: max(received, reportedReceived), sent: max(sent, reportedSent))
        return (FlowByteCount(received: next.received - received, sent: next.sent - sent), next)
    }
}

public struct FlowProgress: Sendable, Equatable {
    public private(set) var received: UInt64?
    public private(set) var sent: UInt64?
    public private(set) var began: TimeInterval?

    public init() {}

    public func counts(outbound: Bool) -> Bool { (outbound ? sent : received) != nil }

    public mutating func pass(offset: Int, count: Int, outbound: Bool, now: TimeInterval?) -> Int? {
        let offset = max(0, offset), count = max(0, count)
        let (end, overflow) = offset.addingReportingOverflow(count)
        let seen = UInt64(overflow ? Int.max : end)
        if outbound { sent = max(sent ?? 0, seen) } else { received = max(received ?? 0, seen) }
        if let now {
            if began == nil { began = now }
            if isDue(now: now) { return nil }
        }
        return max(count, Self.step(after: offset))
    }

    public func isDue(now: TimeInterval) -> Bool {
        guard let began else { return false }
        return now - began >= Self.handOffAge
    }

    static func step(after offset: Int) -> Int { min(max(offset / 8, smallestStep), largestStep) }
    static let smallestStep = 16 << 10, largestStep = 16 << 20
    public static let handOffAge: TimeInterval = 10
}
