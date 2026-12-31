import Foundation

public struct FailedAsks: Sendable {
    private static let limit = 3, mostOfAll = 10
    public private(set) var process: pid_t = 0
    private var count = 0, all = 0

    public init() {}

    public var mayAsk: Bool { count < Self.limit && all < Self.mostOfAll }

    public mutating func registered(process: pid_t) {
        if process != self.process { count = 0 }
        self.process = process
    }

    @discardableResult
    public mutating func ended(process: pid_t, isAnswered: Bool) -> Bool {
        guard process == self.process else { return false }
        count = isAnswered ? 0 : count + 1
        if !isAnswered { all += 1 }
        return !isAnswered && all == Self.mostOfAll
    }
}
