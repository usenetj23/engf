import Foundation
@testable import ENGFCore


struct ReferenceTrafficLedger: Sendable {
    typealias Cell = TrafficLedger.Cell
    typealias Row = TrafficLedger.Row

    struct DirtyKey: Hashable { var resolution: TrafficResolution; var start: Int; var appID: String }

    private var tables: [TrafficResolution: [Int: [String: Cell]]] = [:]
    private var dirty: Set<DirtyKey> = []
    private(set) var apps: [String: AppIdentity] = [:]
    private var changedApps: Set<String> = []

    init() {}

    static func bucketStart(_ date: Date, _ res: TrafficResolution, calendar: Calendar) -> Int {
        TrafficLedger.bucketStart(date, res, calendar: calendar)
    }

    mutating func record(app: AppIdentity, at date: Date, bytesIn: UInt64 = 0, bytesOut: UInt64 = 0,
                                connections: Int = 0, denied: Int = 0, calendar: Calendar = .current) {
        registerApp(app)
        let cell = Cell(bytesIn: bytesIn, bytesOut: bytesOut, connections: connections, denied: denied)
        for res in TrafficResolution.allCases {
            add(cell, res: res, start: Self.bucketStart(date, res, calendar: calendar), appID: app.id)
        }
    }

    mutating func add(_ cell: Cell, res: TrafficResolution, start: Int, appID: String, markDirty: Bool = true) {
        tables[res, default: [:]][start, default: [:]][appID, default: Cell()].add(cell)
        if markDirty { dirty.insert(DirtyKey(resolution: res, start: start, appID: appID)) }
    }

    mutating func registerApp(_ app: AppIdentity) {
        guard apps[app.id] != app else { return }
        apps[app.id] = app
        changedApps.insert(app.id)
    }

    mutating func takeChangedApps() -> [AppIdentity] {
        defer { changedApps.removeAll() }
        return changedApps.compactMap { apps[$0] }
    }

    func cell(_ res: TrafficResolution, start: Int, appID: String) -> Cell {
        tables[res]?[start]?[appID] ?? Cell()
    }

    func rowsByStart(_ res: TrafficResolution) -> [Int: [String: Cell]] { tables[res] ?? [:] }

    mutating func set(_ cell: Cell, res: TrafficResolution, start: Int, appID: String) {
        tables[res, default: [:]][start, default: [:]][appID] = cell
        dirty.insert(DirtyKey(resolution: res, start: start, appID: appID))
    }

    func bucketApps(_ res: TrafficResolution, start: Int) -> [String] {
        guard let byApp = tables[res]?[start] else { return [] }
        return Array(byApp.keys)
    }

    mutating func load(rows: [Row]) {
        for r in rows { add(r.cell, res: r.resolution, start: r.bucketStart, appID: r.appID, markDirty: false) }
    }

    mutating func takeDirty() -> [Row] {
        let keys = dirty
        dirty.removeAll()
        return keys.compactMap { k in
            tables[k.resolution]?[k.start]?[k.appID].map { Row(resolution: k.resolution, bucketStart: k.start, appID: k.appID, cell: $0) }
        }
    }

    var hasDirtyRows: Bool { !dirty.isEmpty }

    var allRows: [Row] {
        tables.flatMap { res, byStart in
            byStart.flatMap { start, byApp in byApp.map { Row(resolution: res, bucketStart: start, appID: $0.key, cell: $0.value) } }
        }
    }

    mutating func removeAll() { tables.removeAll(); dirty.removeAll() }

    @discardableResult
    mutating func prune(now: Date, retention: TrafficRetention = TrafficRetention()) -> [TrafficResolution: Int] {
        var cutoffs: [TrafficResolution: Int] = [:]
        for (res, keep) in retention.seconds {
            let cutoff = Int(now.timeIntervalSince1970 - keep)
            cutoffs[res] = cutoff
            tables[res] = tables[res]?.filter { $0.key >= cutoff }
        }
        return cutoffs
    }

    func series(_ range: TrafficRange, appID: String? = nil, now: Date = Date(), calendar: Calendar = .current) -> [TrafficSample] {
        let table = tables[range.resolution] ?? [:]
        func cell(_ start: Int) -> Cell {
            guard let byApp = table[start] else { return Cell() }
            if let appID { return byApp[appID] ?? Cell() }
            return byApp.values.reduce(into: Cell()) { $0.add($1) }
        }
        func sample(_ start: Int, _ c: Cell) -> TrafficSample {
            TrafficSample(bucketStart: Date(timeIntervalSince1970: TimeInterval(start)), bytesIn: c.bytesIn, bytesOut: c.bytesOut,
                          connections: c.connections, denied: c.denied)
        }
        switch range {
        case .m5, .m15, .h1, .h24:
            let n: Int = [.m5: 30, .m15: 15, .h1: 60, .h24: 24][range]!
            let step = range.resolution.rawValue
            let end = Self.bucketStart(now, range.resolution, calendar: calendar)
            return (0..<n).map { i in let s = end - (n - 1 - i) * step; return sample(s, cell(s)) }
        case .d7, .d30:
            let n = range == .d7 ? 7 : 30
            let today = calendar.startOfDay(for: now)
            return (0..<n).map { i in
                let d = calendar.date(byAdding: .day, value: -(n - 1 - i), to: today) ?? today
                let s = Int(d.timeIntervalSince1970)
                return sample(s, cell(s))
            }
        case .m12:
            let thisMonth = calendar.dateInterval(of: .month, for: now)?.start ?? now
            let months: [Date] = (0..<12).map { i in calendar.date(byAdding: .month, value: -(11 - i), to: thisMonth) ?? thisMonth }
            var sums = [Cell](repeating: Cell(), count: 12)
            for (start, _) in table {
                let d = Date(timeIntervalSince1970: TimeInterval(start))
                guard let idx = months.lastIndex(where: { $0 <= d }), d >= months[0] else { continue }
                sums[idx].add(cell(start))
            }
            return months.enumerated().map { sample(Int($0.element.timeIntervalSince1970), sums[$0.offset]) }
        }
    }

    func columns(_ res: TrafficResolution, edges: [Date]) -> FlowTraffic.Series {
        columns(res, edges: edges, group: { _ in 0 })[0] ?? FlowTraffic.Series(received: Array(repeating: 0, count: max(0, edges.count - 1)), sent: Array(repeating: 0, count: max(0, edges.count - 1)))
    }

    func columns(_ res: TrafficResolution, edges: [Date], group: (String) -> Int?) -> [Int: FlowTraffic.Series] {
        guard edges.count > 1, let table = tables[res] else { return [:] }
        let starts = edges.map { Int($0.timeIntervalSince1970) }, count = edges.count - 1
        var found: [Int: FlowTraffic.Series] = [:]
        for (start, byApp) in table where start >= starts[0] && start < starts[count] {
            guard let next = starts.firstIndex(where: { $0 > start }) else { continue }
            for (app, cell) in byApp where cell.bytesIn > 0 || cell.bytesOut > 0 {
                guard let key = group(app) else { continue }
                found[key, default: FlowTraffic.Series(received: Array(repeating: 0, count: count), sent: Array(repeating: 0, count: count))].received[next - 1] &+= cell.bytesIn
                found[key]?.sent[next - 1] &+= cell.bytesOut
            }
        }
        return found
    }

    func totals(_ range: TrafficRange, appID: String? = nil, now: Date = Date(), calendar: Calendar = .current) -> TrafficTotals {
        series(range, appID: appID, now: now, calendar: calendar).reduce(into: TrafficTotals()) {
            $0.bytesIn &+= $1.bytesIn; $0.bytesOut &+= $1.bytesOut; $0.connections += $1.connections; $0.denied += $1.denied
        }
    }

    func topApps(_ range: TrafficRange, limit: Int = 6, now: Date = Date(), calendar: Calendar = .current) -> [AppTraffic] {
        let table = tables[range.resolution] ?? [:]
        let first = firstBucket(range, now: now, calendar: calendar)
        var perApp: [String: Cell] = [:]
        for (start, byApp) in table where start >= first {
            for (id, c) in byApp { perApp[id, default: Cell()].add(c) }
        }
        return perApp
            .compactMap { id, c -> AppTraffic? in
                guard let app = apps[id], c.bytesIn + c.bytesOut > 0 else { return nil }
                return AppTraffic(app: app, bytesIn: c.bytesIn, bytesOut: c.bytesOut)
            }
            .sorted { $0.total != $1.total ? $0.total > $1.total : $0.app.name < $1.app.name }
            .prefix(limit).map { $0 }
    }

    func topApps(between start: Date, and end: Date, limit: Int = 6, calendar: Calendar = .current) -> [AppTraffic] {
        let lower = Self.bucketStart(min(start, end), .tenSeconds, calendar: calendar)
        let upper = Self.bucketStart(max(start, end), .tenSeconds, calendar: calendar)
        var perApp: [String: Cell] = [:]
        for (bucket, byApp) in tables[.tenSeconds] ?? [:] where bucket >= lower && bucket <= upper {
            for (id, c) in byApp { perApp[id, default: Cell()].add(c) }
        }
        return perApp
            .compactMap { id, c -> AppTraffic? in
                guard let app = apps[id], c.bytesIn + c.bytesOut > 0 else { return nil }
                return AppTraffic(app: app, bytesIn: c.bytesIn, bytesOut: c.bytesOut)
            }
            .sorted { $0.total != $1.total ? $0.total > $1.total : $0.app.name < $1.app.name }
            .prefix(limit).map { $0 }
    }

    private func firstBucket(_ range: TrafficRange, now: Date, calendar: Calendar) -> Int {
        series(range, now: now, calendar: calendar).first.map { Int($0.bucketStart.timeIntervalSince1970) } ?? 0
    }
}

private extension TrafficLedger.Cell {
    func merged(with o: TrafficLedger.Cell) -> TrafficLedger.Cell {
        .init(bytesIn: max(bytesIn, o.bytesIn), bytesOut: max(bytesOut, o.bytesOut),
              connections: max(connections, o.connections), denied: max(denied, o.denied))
    }
}

extension ReferenceTrafficLedger {
    @discardableResult
    mutating func rollUp(now: Date, calendar: Calendar = .current) -> Int {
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

extension ReferenceTrafficLedger {
    func statistics(_ period: StatisticsPeriod, now: Date = Date(), calendar: Calendar = .current) -> TrafficStatistics {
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

extension ReferenceTrafficLedger {
    func sums(_ res: TrafficResolution, from: Int, to: Int) -> (apps: [String: Cell], total: Cell) {
        var perApp: [String: Cell] = [:], total = Cell()
        for (start, byApp) in rowsByStart(res) where start >= from && start < to {
            for (id, cell) in byApp { perApp[id, default: Cell()].add(cell); total.add(cell) }
        }
        return (perApp.filter { $0.value != Cell() }, total)
    }
}
