import Foundation

public final class PendingAnswers: @unchecked Sendable {
    private let lock = NSLock()
    private var outstanding = 0
    private var readingFinished = false

    public init() {}

    public func begin() { lock.withLock { outstanding += 1 } }

    public func end() -> Bool { lock.withLock { outstanding -= 1; return readingFinished && outstanding == 0 } }

    public func finishReading() -> Bool { lock.withLock { readingFinished = true; return outstanding == 0 } }
}
