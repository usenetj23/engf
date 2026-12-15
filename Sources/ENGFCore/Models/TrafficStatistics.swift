import Foundation

public enum StatisticsPeriod: String, Sendable, CaseIterable, Identifiable, Hashable {
    case today, week, month, all
    public var id: String { rawValue }
    public var title: String {
        switch self { case .today: "Today"; case .week: "7 Days"; case .month: "30 Days"; case .all: "All" }
    }
    public var barUnit: Calendar.Component { self == .today ? .hour : .day }
}

public struct AppStatistics: Sendable, Hashable, Identifiable {
    public var app: AppIdentity
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    public var connections: Int
    public var denied: Int
    public var id: String { app.id }
    public var total: UInt64 { bytesIn &+ bytesOut }
    public init(app: AppIdentity, bytesIn: UInt64, bytesOut: UInt64, connections: Int, denied: Int) {
        self.app = app; self.bytesIn = bytesIn; self.bytesOut = bytesOut; self.connections = connections; self.denied = denied
    }
}

public struct TrafficStatistics: Sendable, Hashable {
    public var period: StatisticsPeriod
    public var samples: [TrafficSample]
    public var apps: [AppStatistics]
    public var totals: TrafficTotals

    public init(period: StatisticsPeriod, samples: [TrafficSample], apps: [AppStatistics], totals: TrafficTotals) {
        self.period = period; self.samples = samples; self.apps = apps; self.totals = totals
    }

    public static func empty(_ period: StatisticsPeriod) -> TrafficStatistics {
        TrafficStatistics(period: period, samples: [], apps: [], totals: TrafficTotals())
    }
}

extension TrafficLedger {
    public func statistics(_ period: StatisticsPeriod, now: Date = Date(), calendar: Calendar = .current) -> TrafficStatistics {
        let resolution: TrafficResolution = period == .today ? .hour : .day
        let table = rowsByStart(resolution)
        let today = calendar.startOfDay(for: now)
        let cutoff: Int
        switch period {
        case .today: cutoff = Self.bucketStart(today, .hour, calendar: calendar)
        case .week: cutoff = Int((calendar.date(byAdding: .day, value: -6, to: today) ?? today).timeIntervalSince1970)
        case .month: cutoff = Int((calendar.date(byAdding: .day, value: -29, to: today) ?? today).timeIntervalSince1970)
        case .all: cutoff = 0
        }
        var perApp: [String: Cell] = [:]
        var perBucket: [Int: Cell] = [:]
        for (start, byApp) in table where start >= cutoff {
            for (id, c) in byApp {
                perApp[id, default: Cell()].add(c)
                perBucket[start, default: Cell()].add(c)
            }
        }
        func sample(_ start: Int) -> TrafficSample {
            let c = perBucket[start] ?? Cell()
            return TrafficSample(bucketStart: Date(timeIntervalSince1970: TimeInterval(start)), bytesIn: c.bytesIn, bytesOut: c.bytesOut,
                                 connections: c.connections, denied: c.denied)
        }
        let samples: [TrafficSample]
        switch period {
        case .week, .month:
            samples = series(period == .week ? .d7 : .d30, now: now, calendar: calendar)
        case .today, .all:
            samples = perBucket.keys.sorted().map(sample)
        }
        let apps = perApp.compactMap { id, c -> AppStatistics? in
            guard let app = apps[id], c != Cell() else { return nil }
            return AppStatistics(app: app, bytesIn: c.bytesIn, bytesOut: c.bytesOut, connections: c.connections, denied: c.denied)
        }
        .sorted { $0.total != $1.total ? $0.total > $1.total : $0.app.name < $1.app.name }
        let totals = perBucket.values.reduce(into: TrafficTotals()) {
            $0.bytesIn &+= $1.bytesIn; $0.bytesOut &+= $1.bytesOut; $0.connections += $1.connections; $0.denied += $1.denied
        }
        return TrafficStatistics(period: period, samples: samples, apps: apps, totals: totals)
    }
}
