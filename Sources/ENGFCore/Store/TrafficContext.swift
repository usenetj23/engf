import ENGFRust
import Foundation

public struct TrafficSpike: Sendable, Hashable, Identifiable {
    public var start: Date
    public var end: Date
    public var bytes: UInt64
    public var times: Double
    public var apps: [AppTraffic]
    public var id: Date { start }
}

public struct TrafficContext: Sendable, Hashable {
    public struct Previous: Sendable, Hashable {
        public var totals: TrafficTotals
        public var samples: [TrafficSample]
    }

    public var previous: Previous?
    public var spikes: [TrafficSpike]

    public static let empty = TrafficContext(previous: nil, spikes: [])
}

extension TrafficLedger {
    public static let spikeLimit = 4

    public func context(_ range: TrafficRange, samples: [TrafficSample], appID: String? = nil, now: Date = Date(), calendar: Calendar = .current) -> TrafficContext {
        TrafficContext(previous: previous(range, samples: samples, appID: appID, now: now, calendar: calendar),
                       spikes: spikes(range, samples: samples, appID: appID, now: now))
    }

    private func previous(_ range: TrafficRange, samples: [TrafficSample], appID: String?, now: Date, calendar: Calendar) -> TrafficContext.Previous? {
        func earlier(_ date: Date) -> Date {
            switch range {
            case .m5, .m15, .h1, .h24: date.addingTimeInterval(-range.duration)
            case .d7: calendar.date(byAdding: .day, value: -7, to: date) ?? date
            case .d30: calendar.date(byAdding: .day, value: -30, to: date) ?? date
            case .m12: calendar.date(byAdding: .month, value: -12, to: date) ?? date
            }
        }
        guard let first = samples.first?.bucketStart else { return nil }
        let start = earlier(first), end = earlier(now)
        guard isRecorded(since: start, range, calendar: calendar) else { return nil }
        var before = series(range, appID: appID, now: end, calendar: calendar)
        if range == .m12, let last = before.last {
            let cell = total(.day, from: last.bucketStart, until: first, appID: appID)
            before[before.count - 1] = TrafficSample(bucketStart: last.bucketStart, bytesIn: cell.bytesIn, bytesOut: cell.bytesOut, connections: cell.connections, denied: cell.denied)
        }
        let fine: TrafficResolution = switch range { case .m5, .m15: .tenSeconds; case .h1, .h24: .minute; case .d7, .d30: .hour; case .m12: .day }
        let sum = total(fine, from: start, until: end, appID: appID)
        return .init(totals: TrafficTotals(bytesIn: sum.bytesIn, bytesOut: sum.bytesOut, connections: sum.connections, denied: sum.denied), samples: before)
    }

    private func isRecorded(since start: Date, _ range: TrafficRange, calendar: Calendar) -> Bool {
        guard let firstDay = buckets(.day).first?.start else { return false }
        if firstDay < Int(calendar.startOfDay(for: start).timeIntervalSince1970) { return true }
        guard let first = buckets(range.resolution).first?.start else { return false }
        return first <= Int(start.timeIntervalSince1970) + range.resolution.rawValue
    }

    private func total(_ res: TrafficResolution, from start: Date, until end: Date, appID: String?) -> Cell {
        sums(res, from: Int(start.timeIntervalSince1970), through: Int(end.timeIntervalSince1970) - 1)
            .reduce(into: Cell()) { if appID == nil || $1.id == appID { $0.add($1.cell) } }
    }

    private func spikes(_ range: TrafficRange, samples: [TrafficSample], appID: String?, now: Date) -> [TrafficSpike] {
        let bytes = samples.map { $0.bytesIn &+ $0.bytesOut }
        var columns = [UInt32](repeating: 0, count: Self.spikeLimit), times = [Double](repeating: 0, count: Self.spikeLimit)
        let count = engf_spikes(bytes, bytes.count, &columns, &times, Self.spikeLimit)
        return zip(columns, times).prefix(count).map { column, times in
            let i = Int(column), start = samples[i].bucketStart
            let end = i + 1 < samples.count ? samples[i + 1].bucketStart : now
            let apps = top(sums(range.resolution, from: Int(start.timeIntervalSince1970), through: Int(end.timeIntervalSince1970.rounded(.up)) - 1), limit: 3)
            return TrafficSpike(start: start, end: end, bytes: bytes[i], times: times, apps: apps.filter { appID == nil || $0.app.id == appID })
        }
        .sorted { $0.start < $1.start }
    }
}
