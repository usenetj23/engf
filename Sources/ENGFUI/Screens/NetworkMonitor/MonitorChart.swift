import Foundation
import ENGFCore

nonisolated struct MonitorChartColumns: Equatable, Sendable {
    var resolution: TrafficResolution
    var edges: [Date]
    var seconds: [Double]

    static let most = 180

    static func make(range: TrafficRange, span: DateInterval?, now: Date, calendar: Calendar = .current) -> MonitorChartColumns {
        if let span { return make(span: span, now: now, calendar: calendar) }
        switch range {
        case .m5: return recent(.tenSeconds, count: 30, now: now)
        case .m15: return recent(.tenSeconds, count: 90, now: now)
        case .h1: return recent(.minute, count: 60, now: now)
        case .h24: return recent(.hour, count: 24, now: now)
        case .d7:
            let first = TrafficLedger.bucketStart(calendar.date(byAdding: .day, value: -6, to: calendar.startOfDay(for: now)) ?? now, .hour)
            return recent(.hour, count: (TrafficLedger.bucketStart(now, .hour) - first) / TrafficResolution.hour.rawValue + 1, now: now)
        case .d30: return days(from: calendar.date(byAdding: .day, value: -29, to: now) ?? now, to: now, now: now, calendar: calendar)
        case .m12:
            let month = calendar.dateInterval(of: .month, for: now)?.start ?? now
            let edges = (-11...1).compactMap { calendar.date(byAdding: .month, value: $0, to: month) }
            return MonitorChartColumns(resolution: .day, edges: edges, now: now)
        }
    }

    private static func make(span: DateInterval, now: Date, calendar: Calendar) -> MonitorChartColumns {
        let age = now.timeIntervalSince(span.start), end = min(span.end, now)
        let cutoffs = FlowTraffic.cutoffs(now: now, days: 36_500)
        let fine = [TrafficResolution.tenSeconds, .minute, .hour].first { cutoffs[$0].map { now.timeIntervalSince1970 - Double($0) >= age } ?? false }
        guard let fine else { return days(from: span.start, to: end, now: now, calendar: calendar) }
        let bucket = Double(fine.rawValue)
        let first = (span.start.timeIntervalSince1970 / bucket).rounded(.down)
        let count = max(1, Int((end.timeIntervalSince1970 / bucket).rounded(.down) - first) + 1)
        let joined = (count + most - 1) / most
        let edges = (0...((count + joined - 1) / joined)).map { Date(timeIntervalSince1970: (first + Double($0 * joined)) * bucket) }
        return MonitorChartColumns(resolution: fine, edges: edges, now: now)
    }

    private static func recent(_ resolution: TrafficResolution, count: Int, now: Date) -> MonitorChartColumns {
        let last = TrafficLedger.bucketStart(now, resolution)
        return MonitorChartColumns(resolution: resolution, edges: (0...count).map { Date(timeIntervalSince1970: Double(last + ($0 - count + 1) * resolution.rawValue)) }, now: now)
    }

    private static func days(from start: Date, to end: Date, now: Date, calendar: Calendar) -> MonitorChartColumns {
        let first = calendar.startOfDay(for: start)
        let count = max(0, calendar.dateComponents([.day], from: first, to: end).day ?? 0) + 1
        let joined = (count + most - 1) / most
        let edges = (0...((count + joined - 1) / joined)).compactMap { calendar.date(byAdding: .day, value: $0 * joined, to: first) }
        return MonitorChartColumns(resolution: .day, edges: edges, now: now)
    }

    private init(resolution: TrafficResolution, edges: [Date], now: Date) {
        self.resolution = resolution; self.edges = edges
        seconds = zip(edges, edges.dropFirst()).map { start, end in start > now ? 0 : max(1, min(end, now).timeIntervalSince(start)) }
    }

    init() { resolution = .minute; edges = []; seconds = [] }
}

nonisolated struct MonitorChart: Equatable, Sendable {
    enum Ink: Hashable, Sendable { case received, sent, slot(Int), rest, unsplit }

    struct Series: Identifiable, Equatable, Sendable {
        var id: String
        var title: String
        var ink: Ink
        var received: [UInt64]
        var sent: [UInt64]
        func bytes(_ data: Data) -> [UInt64] {
            switch data {
            case .received: received
            case .sent: sent
            case .total: zip(received, sent).map { $0 &+ $1 }
            }
        }
    }

    enum Data: String, CaseIterable, Identifiable, Sendable {
        case total, received, sent
        var id: String { rawValue }
        var title: String {
            switch self {
            case .total: tr("Total")
            case .received: tr("Received")
            case .sent: tr("Sent")
            }
        }
    }

    var grouping: ConnectionGrouping = .flat
    var columns = MonitorChartColumns()
    var series: [Series] = []

    var isEmpty: Bool { series.isEmpty }
    var isSplit: Bool { grouping != .flat }

    func moment(_ column: Int) -> Date {
        let start = columns.edges[column]
        return start.addingTimeInterval(columns.edges[column + 1].timeIntervalSince(start) / 2)
    }

    func share(of date: Date) -> Double? {
        guard let first = columns.edges.first, let last = columns.edges.last, last > first else { return nil }
        return date.timeIntervalSince(first) / last.timeIntervalSince(first)
    }

    func date(at share: Double) -> Date? {
        guard let first = columns.edges.first, let last = columns.edges.last, last > first else { return nil }
        return first.addingTimeInterval(share * last.timeIntervalSince(first))
    }

    func isDrawn(_ column: Int) -> Bool {
        let length = columns.edges[column + 1].timeIntervalSince(columns.edges[column])
        return columns.seconds[column] > 0 && (column == 0 || columns.seconds[column] >= length / 3)
    }

    func column(at date: Date) -> Int? {
        guard columns.edges.count > 1 else { return nil }
        let next = columns.edges.firstIndex { $0 > date } ?? columns.edges.count - 1
        return min(max(next - 1, 0), columns.seconds.count - 1)
    }
}

struct MonitorChartBuilder {
    struct Request: Equatable {
        var grouping: ConnectionGrouping
        var range: TrafficRange
        var span: DateInterval?
        var isNarrowed: Bool
        var filters: MonitorFilter
        var term: String
        var focus: AppRef?
        var section: UUID?
        var ruleFocus: UUID?
        var scope: ViewScope
    }

    static let largest = 6

    private var last: (request: Request, at: Date)?
    private var slots: [String: Int] = [:]
    private(set) var builds = 0

    static func interval(_ resolution: TrafficResolution) -> TimeInterval {
        switch resolution { case .tenSeconds: 2; case .minute: 5; case .hour, .day: 30 }
    }

    mutating func next(_ request: Request, rows: [MonitorRow], model: AppModel, now: Date) -> MonitorChart? {
        let columns = MonitorChartColumns.make(range: request.range, span: request.span, now: now)
        if let last, last.request == request, now.timeIntervalSince(last.at) < Self.interval(columns.resolution), now >= last.at { return nil }
        if last?.request.grouping != request.grouping { slots = [:] }
        last = (request, now)
        builds += 1
        return make(request, columns: columns, rows: rows, model: model)
    }

    private mutating func make(_ request: Request, columns: MonitorChartColumns, rows: [MonitorRow], model: AppModel) -> MonitorChart {
        let groups = request.grouping == .flat ? [] : rows.filter(\.isGroup)
        let old = !request.isNarrowed && (model.flowTrafficSince ?? .distantFuture) > (columns.edges.first ?? .distantFuture)
        var series: [MonitorChart.Series] = []
        if request.grouping == .apps, old {
            let index = Dictionary(groups.enumerated().compactMap { i, g in g.app.map { ($0.id, i) } }, uniquingKeysWith: { a, _ in a })
            let found = model.ledger.columns(columns.resolution, edges: columns.edges) { index[$0] }
            let ranked = found.sorted { (Self.sum($1.value), $0.key) < (Self.sum($0.value), $1.key) }
            let rest = ranked.dropFirst(Self.largest).map(\.value).reduce(Self.zero(columns)) { Self.adding($0, $1) }
            series = split(FlowTraffic.Split(groups: ranked.prefix(Self.largest).map { ($0.key, $0.value) }, rest: rest), groups: groups)
            return MonitorChart(grouping: request.grouping, columns: columns, series: series)
        }
        var flows: [UInt64] = [], members: [UInt32] = []
        func list(_ servers: [MonitorRow], in group: Int) {
            for row in servers {
                guard let key = row.shared?.storedKey else { continue }
                flows.append(key); members.append(UInt32(group))
            }
        }
        if request.grouping == .flat { list(rows, in: 0) } else { for (i, group) in groups.enumerated() { list(group.servers, in: i) } }
        let found = model.flowTraffic.split(columns.resolution, edges: columns.edges, flows: flows, members: members, limit: request.grouping == .flat ? 1 : Self.largest)
        var unsplit = Self.zero(columns)
        if old {
            let all = model.ledger.columns(columns.resolution, edges: columns.edges)
            let known = found.groups.map(\.series).reduce(found.rest) { Self.adding($0, $1) }
            let since = model.flowTrafficSince ?? .distantFuture
            for i in unsplit.received.indices where columns.edges[i] < since {
                unsplit.received[i] = all.received[i] - min(all.received[i], known.received[i])
                unsplit.sent[i] = all.sent[i] - min(all.sent[i], known.sent[i])
            }
        }
        if request.grouping == .flat {
            let moved = Self.adding(found.groups.first?.series ?? Self.zero(columns), unsplit)
            if !moved.isEmpty {
                let none = [UInt64](repeating: 0, count: columns.seconds.count)
                series = [.init(id: "received", title: tr("Received"), ink: .received, received: moved.received, sent: none),
                          .init(id: "sent", title: tr("Sent"), ink: .sent, received: none, sent: moved.sent)]
            }
        } else {
            series = split(found, groups: groups)
            if !unsplit.isEmpty { series.append(.init(id: "unsplit", title: tr("Not broken down"), ink: .unsplit, received: unsplit.received, sent: unsplit.sent)) }
        }
        return MonitorChart(grouping: request.grouping, columns: columns, series: series)
    }

    private mutating func split(_ found: FlowTraffic.Split, groups: [MonitorRow]) -> [MonitorChart.Series] {
        let shown = found.groups.filter { groups.indices.contains($0.group) }
        let ids = Set(shown.map { groups[$0.group].id })
        slots = slots.filter { ids.contains($0.key) }
        var series = shown.map { group, moved -> MonitorChart.Series in
            let row = groups[group]
            let slot = slots[row.id] ?? (0..<Self.largest).first { !slots.values.contains($0) } ?? 0
            slots[row.id] = slot
            return .init(id: row.id, title: row.title, ink: .slot(slot), received: moved.received, sent: moved.sent)
        }
        series.sort { Self.place($0.ink) < Self.place($1.ink) }
        if !found.rest.isEmpty { series.append(.init(id: "rest", title: tr("Other"), ink: .rest, received: found.rest.received, sent: found.rest.sent)) }
        return series
    }

    private static func place(_ ink: MonitorChart.Ink) -> Int { if case .slot(let i) = ink { i } else { largest } }
    private static func zero(_ columns: MonitorChartColumns) -> FlowTraffic.Series {
        let none = [UInt64](repeating: 0, count: columns.seconds.count)
        return FlowTraffic.Series(received: none, sent: none)
    }
    private static func sum(_ s: FlowTraffic.Series) -> UInt64 { s.received.reduce(0, &+) &+ s.sent.reduce(0, &+) }
    private static func adding(_ a: FlowTraffic.Series, _ b: FlowTraffic.Series) -> FlowTraffic.Series {
        FlowTraffic.Series(received: zip(a.received, b.received).map { $0 &+ $1 }, sent: zip(a.sent, b.sent).map { $0 &+ $1 })
    }
}
