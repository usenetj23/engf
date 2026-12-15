import ENGFCore

struct IntervalRate: Sendable, Equatable {
    private(set) var received: Double = 0
    private(set) var sent: Double = 0
    private(set) var seconds: Double = 0

    mutating func add(received: Double, sent: Double, seconds: Double) {
        self.received += received
        self.sent += sent
        self.seconds += seconds
    }

    mutating func take() -> RatePoint {
        defer { self = IntervalRate() }
        guard seconds > 0 else { return RatePoint(received: 0, sent: 0) }
        return RatePoint(received: received / seconds, sent: sent / seconds)
    }
}
