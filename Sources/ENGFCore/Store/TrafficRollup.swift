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

extension TrafficLedger.Cell {
    func merged(with o: TrafficLedger.Cell) -> TrafficLedger.Cell {
        .init(bytesIn: max(bytesIn, o.bytesIn), bytesOut: max(bytesOut, o.bytesOut),
              connections: max(connections, o.connections), denied: max(denied, o.denied))
    }
}

extension TrafficLedger {
    @discardableResult
    public mutating func rollUp(now: Date, calendar: Calendar = .current) -> Int {
        let hourNow = Self.bucketStart(now, .hour, calendar: calendar)
        let dayNow = Self.bucketStart(now, .day, calendar: calendar)
        return roll(from: .minute, to: .hour, before: hourNow, calendar: calendar)
            + roll(from: .hour, to: .day, before: dayNow, calendar: calendar)
    }

    private mutating func roll(from fine: TrafficResolution, to coarse: TrafficResolution, before limit: Int,
                               calendar: Calendar) -> Int {
        var sums: [Int: [String: Cell]] = [:]
        for (start, byApp) in rowsByStart(fine) {
            let target = Self.bucketStart(Date(timeIntervalSince1970: TimeInterval(start)), coarse, calendar: calendar)
            guard target < limit else { continue }
            for (id, c) in byApp { sums[target, default: [:]][id, default: Cell()].add(c) }
        }
        var changed = 0
        for (target, byApp) in sums {
            for (id, sum) in byApp {
                let have = cell(coarse, start: target, appID: id)
                let merged = have.merged(with: sum)
                guard merged != have else { continue }
                set(merged, res: coarse, start: target, appID: id)
                changed += 1
            }
        }
        return changed
    }
}
