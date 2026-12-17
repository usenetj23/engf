import Foundation

public struct TrafficRetention: Sendable, Hashable {
    public static let tenSecondsKept: TimeInterval = 3600
    public static let minuteKept: TimeInterval = 48 * 3600
    public static let hourKept: TimeInterval = 60 * 86_400
    public static let minimumDayDays = 3 * 365

    public var dayDays: Int

    public init(historyDays: Int = TrafficRetention.minimumDayDays) {
        dayDays = max(historyDays, Self.minimumDayDays)
    }

    public var seconds: [TrafficResolution: TimeInterval] {
        [.tenSeconds: Self.tenSecondsKept, .minute: Self.minuteKept, .hour: Self.hourKept, .day: TimeInterval(dayDays) * 86_400]
    }
}

extension TrafficLedger {
    @discardableResult
    public mutating func rollUp(now: Date, calendar: Calendar = .current) -> Int {
        let hourNow = Self.bucketStart(now, .hour, calendar: calendar)
        let dayNow = Self.bucketStart(now, .day, calendar: calendar)
        func start(_ bucket: Int, _ res: TrafficResolution) -> Int {
            Self.bucketStart(Date(timeIntervalSince1970: TimeInterval(bucket)), res, calendar: calendar)
        }
        return roll(from: .minute, to: .hour, before: hourNow) { start($0, .hour) } + roll(from: .hour, to: .day, before: dayNow) { start($0, .day) }
    }
}
