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
        refill(now: now)
        tokens -= Double(max(bytes, 0))
        return debt
    }

    public mutating func backlog(now: TimeInterval) -> TimeInterval {
        refill(now: now)
        return debt
    }

    private var debt: TimeInterval { tokens >= 0 ? 0 : -tokens / bytesPerSecond }

    private mutating func refill(now: TimeInterval) {
        if let updated, now > updated { tokens = min(burst, tokens + (now - updated) * bytesPerSecond) }
        updated = max(updated ?? now, now)
    }
}

public struct DatagramAllowance: Sendable, Equatable {
    static let seconds = 0.25
    static let minimum = 16_384
    static let maximum = 1_048_576

    public let capacity: Int
    public private(set) var queued = 0

    public init(bytesPerSecond: Int) {
        capacity = min(max(Int(Double(bytesPerSecond) * Self.seconds), Self.minimum), Self.maximum)
    }

    public mutating func admit(_ bytes: Int) -> Bool {
        guard queued == 0 || queued + bytes <= capacity else { return false }
        queued += bytes
        return true
    }

    public mutating func release(_ bytes: Int) { queued = max(0, queued - bytes) }
}

public final class SpeedLimiter: @unchecked Sendable {
    public enum Direction: Sendable { case down, up }

    private struct Key: Hashable { var app: String; var direction: Direction }
    private struct Buckets { var all: TokenBucket; var datagrams: TokenBucket }
    private let lock = NSLock()
    private var buckets: [Key: Buckets] = [:]

    static let maxDatagramWait: TimeInterval = 0.5

    public init() {}

    public func delay(app: String, direction: Direction, bytes: Int, limit: SpeedLimit, now: TimeInterval) -> TimeInterval {
        withBuckets(app: app, direction: direction, limit: limit) { $0.all.reserve(bytes, now: now) } ?? 0
    }

    public func datagramDelay(app: String, direction: Direction, bytes: Int, limit: SpeedLimit, now: TimeInterval) -> TimeInterval? {
        let wait: TimeInterval?? = withBuckets(app: app, direction: direction, limit: limit) { buckets in
            let common = buckets.all.backlog(now: now), own = buckets.datagrams.backlog(now: now)
            guard min(common, own) <= Self.maxDatagramWait else { return nil }
            let commonWait = buckets.all.reserve(bytes, now: now)
            return common <= own ? commonWait : min(commonWait, buckets.datagrams.reserve(bytes, now: now))
        }
        return wait ?? 0
    }

    private func withBuckets<T>(app: String, direction: Direction, limit: SpeedLimit, _ body: (inout Buckets) -> T) -> T? {
        let key = Key(app: app, direction: direction)
        guard let rate = direction == .down ? limit.downBytesPerSecond : limit.upBytesPerSecond else {
            lock.withLock { _ = buckets.removeValue(forKey: key) }
            return nil
        }
        return lock.withLock {
            var pair = buckets[key] ?? Buckets(all: TokenBucket(bytesPerSecond: rate), datagrams: TokenBucket(bytesPerSecond: max(rate / 2, 1)))
            if Int(pair.all.bytesPerSecond) != rate {
                pair.all.setRate(rate)
                pair.datagrams.setRate(max(rate / 2, 1))
            }
            defer { buckets[key] = pair }
            return body(&pair)
        }
    }
}
