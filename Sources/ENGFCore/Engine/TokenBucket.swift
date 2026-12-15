import Foundation

public struct TokenBucket: Sendable, Equatable {
    public private(set) var bytesPerSecond: Double
    public private(set) var burst: Double
    private var tokens: Double
    private var updated: TimeInterval?

    public init(bytesPerSecond: Int, burstSeconds: Double = 0.25) {
        let rate = Double(max(bytesPerSecond, 1))
        self.bytesPerSecond = rate
        self.burst = max(rate * burstSeconds, 1)
        self.tokens = burst
    }

    public mutating func setRate(_ bytesPerSecond: Int, burstSeconds: Double = 0.25) {
        let rate = Double(max(bytesPerSecond, 1))
        self.bytesPerSecond = rate
        burst = max(rate * burstSeconds, 1)
        tokens = min(tokens, burst)
    }

    public mutating func reserve(_ bytes: Int, now: TimeInterval) -> TimeInterval {
        if let updated, now > updated { tokens = min(burst, tokens + (now - updated) * bytesPerSecond) }
        updated = max(updated ?? now, now)
        tokens -= Double(max(bytes, 0))
        return tokens >= 0 ? 0 : -tokens / bytesPerSecond
    }
}

public final class SpeedLimiter: @unchecked Sendable {
    public enum Direction: Sendable { case down, up }

    private struct Key: Hashable { var app: String; var direction: Direction }
    private let lock = NSLock()
    private var buckets: [Key: TokenBucket] = [:]

    public init() {}

    public func delay(app: String, direction: Direction, bytes: Int, limit: SpeedLimit, now: TimeInterval) -> TimeInterval {
        let key = Key(app: app, direction: direction)
        guard let rate = direction == .down ? limit.downBytesPerSecond : limit.upBytesPerSecond else {
            lock.withLock { _ = buckets.removeValue(forKey: key) }
            return 0
        }
        return lock.withLock {
            var bucket = buckets[key] ?? TokenBucket(bytesPerSecond: rate)
            if Int(bucket.bytesPerSecond) != rate { bucket.setRate(rate) }
            let wait = bucket.reserve(bytes, now: now)
            buckets[key] = bucket
            return wait
        }
    }
}
