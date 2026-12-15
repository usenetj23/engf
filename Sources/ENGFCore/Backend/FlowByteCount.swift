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
