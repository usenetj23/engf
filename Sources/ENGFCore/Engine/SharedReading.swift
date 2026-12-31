import Foundation

public final class SharedReading<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var last: (value: Value, change: UInt64, at: Duration)?
    private let freshFor: Duration

    public init(freshFor: Duration = .milliseconds(100)) { self.freshFor = freshFor }

    public func value(change: () -> UInt64, now: () -> Duration, read: () -> Value) -> Value {
        lock.withLock {
            let begun = (change: change(), at: now())
            if let last, last.change == begun.change, begun.at - last.at < freshFor { return last.value }
            let value = read()
            last = (value, begun.change, begun.at)
            return value
        }
    }
}
