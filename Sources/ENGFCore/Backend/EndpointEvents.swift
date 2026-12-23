import Foundation

public final class EventLossCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var last: UInt64?
    private var lost = 0

    public init() {}

    @discardableResult
    public func received(_ number: UInt64) -> Int {
        lock.withLock {
            defer { last = number }
            guard let last, number > last else { return 0 }
            let missing = Int(clamping: number - last - 1)
            lost = lost.addingReportingOverflow(missing).overflow ? .max : lost + missing
            return missing
        }
    }

    public var total: Int { lock.withLock { lost } }
}

public final class SingleAnswer: @unchecked Sendable {
    private let lock = NSLock()
    private var isTaken = false

    public init() {}

    public func claim() -> Bool {
        lock.withLock {
            defer { isTaken = true }
            return !isTaken
        }
    }
}

public enum EndpointDeadline {
    static let minimumReserve: UInt64 = 1_000_000_000
    static let maximumReserve: UInt64 = 5_000_000_000

    public static func fallbackDelay(remaining: UInt64) -> UInt64 {
        if remaining <= 2 * minimumReserve { return remaining / 2 }
        return remaining - min(max(remaining / 5, minimumReserve), maximumReserve)
    }
}
