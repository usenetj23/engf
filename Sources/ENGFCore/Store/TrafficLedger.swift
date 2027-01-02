import ENGFRust
import Foundation

public struct TrafficLedger: Sendable {
    public struct Cell: Sendable, Hashable {
        public var bytesIn: UInt64 = 0
        public var bytesOut: UInt64 = 0
        public var connections: Int = 0
        public var denied: Int = 0
        public init(bytesIn: UInt64 = 0, bytesOut: UInt64 = 0, connections: Int = 0, denied: Int = 0) {
            self.bytesIn = bytesIn; self.bytesOut = bytesOut; self.connections = connections; self.denied = denied
        }
        public mutating func add(_ o: Cell) {
            bytesIn &+= o.bytesIn; bytesOut &+= o.bytesOut; connections += o.connections; denied += o.denied
        }
    }

    public struct Row: Sendable, Hashable {
        public var resolution: TrafficResolution
        public var bucketStart: Int
        public var appID: String
        public var cell: Cell
        public init(resolution: TrafficResolution, bucketStart: Int, appID: String, cell: Cell) {
            self.resolution = resolution; self.bucketStart = bucketStart; self.appID = appID; self.cell = cell
        }
    }

    private final class Storage: @unchecked Sendable {
        let ledger: OpaquePointer
        init(_ ledger: OpaquePointer = engf_ledger_new()) { self.ledger = ledger }
        deinit { engf_ledger_free(ledger) }
    }

    private var storage = Storage()
    private var numbers: [String: UInt32] = [:]
    private var ids: [String] = []
    private static let all = UInt32.max, unknown = UInt32.max - 1

    public private(set) var apps: [String: AppIdentity] = [:]
    private var changedApps: Set<String> = []

    public init() {}

    public static func bucketStart(_ date: Date, _ res: TrafficResolution, calendar: Calendar = .current) -> Int {
        if res == .day { return Int(calendar.startOfDay(for: date).timeIntervalSince1970) }
        let step = Double(res.rawValue)
        return Int((date.timeIntervalSince1970 / step).rounded(.down) * step)
    }

    private func reading<T>(_ body: (OpaquePointer) -> T) -> T { withExtendedLifetime(storage) { body(storage.ledger) } }

    private mutating func changing() -> OpaquePointer {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_ledger_copy(storage.ledger)) }
        return storage.ledger
    }

    private mutating func number(_ id: String) -> UInt32 {
        if let known = numbers[id] {
            if !ids[Int(known)].utf8.elementsEqual(id.utf8) { ids[Int(known)] = id }
            return known
        }
        let new = UInt32(ids.count)
        ids.append(id)
        numbers[id] = new
        return new
    }

    private func known(_ id: String?) -> UInt32 { id.map { numbers[$0] ?? Self.unknown } ?? Self.all }

    public mutating func record(app: AppIdentity, at date: Date, bytesIn: UInt64 = 0, bytesOut: UInt64 = 0,
                                connections: Int = 0, denied: Int = 0, calendar: Calendar = .current) {
        registerApp(app)
        let cell = Cell(bytesIn: bytesIn, bytesOut: bytesOut, connections: connections, denied: denied)
        let starts = TrafficResolution.allCases.map { Int64(Self.bucketStart(date, $0, calendar: calendar)) }
        let app = number(app.id)
        engf_ledger_record(changing(), app, starts, cell.raw)
    }

    public mutating func add(_ cell: Cell, res: TrafficResolution, start: Int, appID: String, markDirty: Bool = true) {
        var row = EngfLedgerRow(cell: cell.raw, start: Int64(start), resolution: res.number, app: number(appID))
        engf_ledger_add(changing(), &row, 1, markDirty)
    }

    public mutating func registerApp(_ app: AppIdentity) {
        guard apps[app.id] != app else { return }
        apps[app.id] = app
        changedApps.insert(app.id)
    }

    public mutating func takeChangedApps() -> [AppIdentity] {
        defer { changedApps.removeAll() }
        return changedApps.compactMap { apps[$0] }
    }

    public func cell(_ res: TrafficResolution, start: Int, appID: String) -> Cell {
        var cell = EngfLedgerCell()
        _ = reading { engf_ledger_cell($0, res.number, Int64(start), known(appID), &cell) }
        return Cell(cell)
    }

    func sums(_ res: TrafficResolution, from first: Int, through last: Int = .max) -> [(id: String, cell: Cell)] {
        reading { ledger in
            rows(upTo: ids.count) { engf_ledger_apps(ledger, res.number, Int64(first), Int64(last), $0, $1) }
        }.map { (ids[Int($0.app)], Cell($0.cell)) }
    }

    struct UnusualUpload { let appID: String, sent: UInt64, usual: UInt64, most: UInt64, start: Date }

    func unusualUploads(edges: [Date]) -> [UnusualUpload] {
        guard !ids.isEmpty else { return [] }
        let edges = edges.map { Int64($0.timeIntervalSince1970) }
        let found = [EngfUnusualUpload](unsafeUninitializedCapacity: ids.count) { buffer, filled in
            buffer.initialize(repeating: EngfUnusualUpload())
            filled = min(reading { engf_ledger_unusual_uploads($0, edges, edges.count, buffer.baseAddress, ids.count) }, ids.count)
        }
        return found.map { UnusualUpload(appID: ids[Int($0.app)], sent: $0.sent, usual: $0.usual, most: $0.most, start: Date(timeIntervalSince1970: TimeInterval($0.start))) }
    }

    func buckets(_ res: TrafficResolution, from first: Int = .min) -> [(start: Int, cell: Cell)] {
        reading { ledger in
            rows(upTo: engf_ledger_buckets(ledger, res.number, Int64(first), nil, 0)) { engf_ledger_buckets(ledger, res.number, Int64(first), $0, $1) }
        }.map { (Int($0.start), Cell($0.cell)) }
    }

    private func rows(upTo capacity: Int, _ fill: (UnsafeMutablePointer<EngfLedgerRow>?, Int) -> Int) -> [EngfLedgerRow] {
        guard capacity > 0 else { return [] }
        return [EngfLedgerRow](unsafeUninitializedCapacity: capacity) { buffer, filled in
            buffer.initialize(repeating: EngfLedgerRow())
            filled = min(fill(buffer.baseAddress, capacity), capacity)
        }
    }

    private func row(_ r: EngfLedgerRow) -> Row? {
        TrafficResolution(rawValue: Int(r.resolution)).map { Row(resolution: $0, bucketStart: Int(r.start), appID: ids[Int(r.app)], cell: Cell(r.cell)) }
    }

    mutating func roll(from fine: TrafficResolution, to coarse: TrafficResolution, before limit: Int, target: (Int) -> Int) -> Int {
        let starts = buckets(fine).map(\.start)
        return engf_ledger_roll(changing(), fine.number, coarse.number, starts.map { Int64($0) }, starts.map { Int64(target($0)) }, starts.count, Int64(limit))
    }

    public func bucketApps(_ res: TrafficResolution, start: Int) -> [String] {
        reading { ledger in ids.filter { engf_ledger_cell(ledger, res.number, Int64(start), known($0), nil) } }
    }

    public mutating func load(rows: [Row]) {
        let raw = rows.map { EngfLedgerRow(cell: $0.cell.raw, start: Int64($0.bucketStart), resolution: $0.resolution.number, app: number($0.appID)) }
        engf_ledger_add(changing(), raw, raw.count, false)
    }

    public mutating func takeDirty() -> [Row] {
        let ledger = changing()
        return rows(upTo: engf_ledger_dirty_count(ledger)) { engf_ledger_take_dirty(ledger, $0, $1) }.compactMap(row)
    }

    public var hasDirtyRows: Bool { reading(engf_ledger_dirty_count) > 0 }

    public mutating func markDirty(_ rows: [Row]) {
        guard !rows.isEmpty else { return }
        let raw = rows.map { EngfLedgerRow(cell: $0.cell.raw, start: Int64($0.bucketStart), resolution: $0.resolution.number, app: known($0.appID)) }
        engf_ledger_mark_dirty(changing(), raw, raw.count)
    }

    public var allRows: [Row] {
        reading { ledger in rows(upTo: engf_ledger_row_count(ledger)) { engf_ledger_rows(ledger, $0, $1) } }.compactMap(row)
    }

    public mutating func removeAll() { engf_ledger_clear(changing()) }

    @discardableResult
    public mutating func prune(now: Date, retention: TrafficRetention = TrafficRetention()) -> [TrafficResolution: Int] {
        var cutoffs: [TrafficResolution: Int] = [:]
        for (res, keep) in retention.seconds {
            let cutoff = Int(now.timeIntervalSince1970 - keep)
            cutoffs[res] = cutoff
            engf_ledger_prune(changing(), res.number, Int64(cutoff))
        }
        return cutoffs
    }

    public func series(_ range: TrafficRange, appID: String? = nil, now: Date = Date(), calendar: Calendar = .current) -> [TrafficSample] {
        func samples(_ starts: [Int], _ read: (OpaquePointer, UInt32, UnsafePointer<Int64>?, Int, UInt32, UnsafeMutablePointer<EngfLedgerCell>?) -> Void) -> [TrafficSample] {
            var cells = [EngfLedgerCell](repeating: EngfLedgerCell(), count: starts.count)
            reading { read($0, range.resolution.number, starts.map { Int64($0) }, starts.count, known(appID), &cells) }
            return zip(starts, cells).map { sample($0, Cell($1)) }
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
            return samples((0..<n).map { end - (n - 1 - $0) * step }, engf_ledger_cells)
        case .d7, .d30:
            let n = range == .d7 ? 7 : 30
            let today = calendar.startOfDay(for: now)
            return samples((0..<n).map { i in
                Int((calendar.date(byAdding: .day, value: -(n - 1 - i), to: today) ?? today).timeIntervalSince1970)
            } + [Int(now.timeIntervalSince1970) + Self.halfDay + 1], engf_ledger_periods).dropLast()
        case .m12:
            let thisMonth = calendar.dateInterval(of: .month, for: now)?.start ?? now
            let months: [Date] = (0..<12).map { i in calendar.date(byAdding: .month, value: -(11 - i), to: thisMonth) ?? thisMonth }
            return samples(months.map { Int($0.timeIntervalSince1970) }, engf_ledger_periods)
        }
    }

    public func columns(_ res: TrafficResolution, edges: [Date]) -> FlowTraffic.Series {
        columns(res, edges: edges, group: { _ in 0 })[0] ?? FlowTraffic.Series(received: Array(repeating: 0, count: max(0, edges.count - 1)), sent: Array(repeating: 0, count: max(0, edges.count - 1)))
    }

    public func columns(_ res: TrafficResolution, edges: [Date], group: (String) -> Int?) -> [Int: FlowTraffic.Series] {
        guard edges.count > 1 else { return [:] }
        let starts = edges.map { Int64($0.timeIntervalSince1970) }, count = edges.count - 1
        var keys: [Int] = [], places: [Int: UInt32] = [:]
        let groups = ids.map { id -> UInt32 in
            guard let key = group(id) else { return .max }
            if let place = places[key] { return place }
            places[key] = UInt32(keys.count)
            keys.append(key)
            return UInt32(keys.count - 1)
        }
        var found = [Bool](repeating: false, count: keys.count)
        var received = [UInt64](repeating: 0, count: keys.count * count), sent = received
        reading { engf_ledger_columns($0, res.number, starts, starts.count, groups, groups.count, keys.count, &found, &received, &sent) }
        return Dictionary(uniqueKeysWithValues: keys.indices.filter { found[$0] }.map { i in
            let part = i * count..<(i + 1) * count
            return (keys[i], FlowTraffic.Series(received: Array(received[part]), sent: Array(sent[part])))
        })
    }

    public func totals(_ range: TrafficRange, appID: String? = nil, now: Date = Date(), calendar: Calendar = .current) -> TrafficTotals {
        series(range, appID: appID, now: now, calendar: calendar).reduce(into: TrafficTotals()) {
            $0.bytesIn &+= $1.bytesIn; $0.bytesOut &+= $1.bytesOut; $0.connections += $1.connections; $0.denied += $1.denied
        }
    }

    public func topApps(_ range: TrafficRange, limit: Int = 6, now: Date = Date(), calendar: Calendar = .current) -> [AppTraffic] {
        let first = firstBucket(range, now: now, calendar: calendar) - (range.resolution == .day ? Self.halfDay : 0)
        return top(sums(range.resolution, from: first), limit: limit)
    }

    public func topApps(between start: Date, and end: Date, limit: Int = 6, calendar: Calendar = .current) -> [AppTraffic] {
        let lower = Self.bucketStart(min(start, end), .tenSeconds, calendar: calendar)
        let upper = Self.bucketStart(max(start, end), .tenSeconds, calendar: calendar)
        return top(sums(.tenSeconds, from: lower, through: upper), limit: limit)
    }

    func top(_ sums: [(id: String, cell: Cell)], limit: Int) -> [AppTraffic] {
        sums.compactMap { id, c -> AppTraffic? in
            guard let app = apps[id], c.bytesIn + c.bytesOut > 0 else { return nil }
            return AppTraffic(app: app, bytesIn: c.bytesIn, bytesOut: c.bytesOut)
        }
        .sorted { $0.total != $1.total ? $0.total > $1.total : $0.app.name < $1.app.name }
        .prefix(limit).map { $0 }
    }

    private static let halfDay = 43_200

    private func firstBucket(_ range: TrafficRange, now: Date, calendar: Calendar) -> Int {
        series(range, now: now, calendar: calendar).first.map { Int($0.bucketStart.timeIntervalSince1970) } ?? 0
    }
}

private extension TrafficLedger.Cell {
    init(_ c: EngfLedgerCell) { self.init(bytesIn: c.received, bytesOut: c.sent, connections: Int(c.connections), denied: Int(c.denied)) }
    var raw: EngfLedgerCell { EngfLedgerCell(received: bytesIn, sent: bytesOut, connections: Int64(connections), denied: Int64(denied)) }
}

private extension TrafficResolution {
    var number: UInt32 { UInt32(rawValue) }
}
