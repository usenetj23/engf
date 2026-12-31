import ENGFRust
import Foundation

public struct TokenBucket: Sendable, Equatable {
    private var bucket: EngfBucket

    public var bytesPerSecond: Double { bucket.rate }
    public var burst: Double { bucket.burst }

    public init(bytesPerSecond: Int, burstSeconds: Double = 0.25) {
        bucket = engf_bucket_new(Int64(bytesPerSecond), burstSeconds)
    }

    public mutating func setRate(_ bytesPerSecond: Int, burstSeconds: Double = 0.25) {
        engf_bucket_set_rate(&bucket, Int64(bytesPerSecond), burstSeconds)
    }

    public mutating func reserve(_ bytes: Int, now: TimeInterval) -> TimeInterval { engf_bucket_reserve(&bucket, Int64(bytes), now) }

    public mutating func backlog(now: TimeInterval) -> TimeInterval { engf_bucket_reserve(&bucket, 0, now) }

    public static func == (a: Self, b: Self) -> Bool {
        let (a, b) = (a.bucket, b.bucket)
        return a.rate == b.rate && a.burst == b.burst && a.tokens == b.tokens && a.updated == b.updated && a.is_started == b.is_started
    }
}

public final class SpeedLimiter: @unchecked Sendable {
    public enum Direction: Sendable { case down, up }

    let limiter: OpaquePointer = engf_limiter_new()

    public init() {}

    deinit { engf_limiter_free(limiter) }

    func delay(app: String, direction: Direction, bytes: Int, limit: SpeedLimit, now: TimeInterval) -> TimeInterval {
        wait(app, direction, bytes, limit, now, isDatagram: false)
    }

    func datagramDelay(app: String, direction: Direction, bytes: Int, limit: SpeedLimit, now: TimeInterval) -> TimeInterval? {
        let seconds = wait(app, direction, bytes, limit, now, isDatagram: true)
        return seconds < 0 ? nil : seconds
    }

    private func wait(_ app: String, _ direction: Direction, _ bytes: Int, _ limit: SpeedLimit, _ now: TimeInterval, isDatagram: Bool) -> TimeInterval {
        let rate = (direction == .down ? limit.downBytesPerSecond : limit.upBytesPerSecond) ?? 0
        var app = app
        return app.withUTF8 {
            engf_limiter_delay(limiter, $0.baseAddress, $0.count, direction == .up, isDatagram, Int64(bytes), Int64(rate), now)
        }
    }
}
