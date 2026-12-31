import ENGFRust
import Foundation

public final class FlowTraffic {
    public struct Row: Sendable, Hashable {
        public var resolution: TrafficResolution
        public var start: Int
        public var flow: UInt64
        public var received: UInt64
        public var sent: UInt64
        public var opened: UInt32
        public init(resolution: TrafficResolution, start: Int, flow: UInt64, received: UInt64, sent: UInt64, opened: UInt32 = 0) {
            self.resolution = resolution; self.start = start; self.flow = flow; self.received = received; self.sent = sent; self.opened = opened
        }
    }

    public struct Series: Sendable, Hashable {
        public var received: [UInt64]
        public var sent: [UInt64]
        public init(received: [UInt64], sent: [UInt64]) { self.received = received; self.sent = sent }
        public var isEmpty: Bool { !received.contains { $0 > 0 } && !sent.contains { $0 > 0 } }
    }

    public struct Split: Sendable, Hashable {
        public var groups: [(group: Int, series: Series)]
        public var rest: Series
        public init(groups: [(group: Int, series: Series)], rest: Series) { self.groups = groups; self.rest = rest }
        public static func == (a: Split, b: Split) -> Bool {
            a.rest == b.rest && a.groups.map(\.group) == b.groups.map(\.group) && a.groups.map(\.series) == b.groups.map(\.series)
        }
        public func hash(into hasher: inout Hasher) { hasher.combine(rest); for g in groups { hasher.combine(g.group); hasher.combine(g.series) } }
    }

    private let store = engf_flows_new()
    var handle: OpaquePointer? { store }

    public init() {}
    deinit { engf_flows_free(store) }

    public static func key(_ id: String) -> UInt64 {
        var id = id
        return id.withUTF8 { engf_flow_key($0.baseAddress, $0.count) }
    }

    static func refusedKey(_ key: UInt64) -> UInt64 { engf_flow_refused_key(key) }

    public static func cutoffs(now: Date, days: Int) -> [TrafficResolution: Int] {
        let keep: [TrafficResolution: Double] = [.tenSeconds: 3_600, .minute: 6 * 3_600, .hour: 8 * 86_400, .day: Double(max(1, days)) * 86_400]
        return keep.mapValues { Int(now.timeIntervalSince1970 - $0) }
    }

    public func record(_ moved: [(id: String, received: UInt64, sent: UInt64)], opened: [String: Int] = [:], refused: [String: Int] = [:], at date: Date,
                       calendar: Calendar = .current) {
        guard !moved.isEmpty || !opened.isEmpty || !refused.isEmpty else { return }
        let starts = TrafficResolution.allCases.map { Int64(TrafficLedger.bucketStart(date, $0, calendar: calendar)) }
        for m in moved { engf_flows_record(store, Self.key(m.id), starts, m.received, m.sent, 0) }
        for (id, count) in opened { engf_flows_record(store, Self.key(id), starts, 0, 0, UInt32(clamping: count)) }
        for (id, count) in refused { engf_flows_record_refused(store, Self.key(id), starts, UInt32(clamping: count)) }
    }

    public func noteAllRefused(_ id: String) { engf_flows_all_refused(store, Self.key(id)) }

    public func expectRefusals(of ids: [String]) {
        let keys = ids.map(Self.key)
        engf_flows_expect_refused(store, keys, keys.count)
    }

    public func load(_ rows: [Row]) {
        let raw = rows.map { EngfFlowRow(resolution: UInt32($0.resolution.rawValue), opened: $0.opened, start: Int64($0.start), flow: $0.flow, received: $0.received, sent: $0.sent) }
        engf_flows_load(store, raw, raw.count)
    }

    public func takeDirty() -> [Row] {
        let count = engf_flows_dirty_count(store)
        guard count > 0 else { return [] }
        let raw = [EngfFlowRow](unsafeUninitializedCapacity: count) { buffer, filled in
            buffer.initialize(repeating: EngfFlowRow())
            filled = engf_flows_take_dirty(store, buffer.baseAddress, count)
        }
        return Self.rows(raw)
    }

    private static func rows(_ raw: [EngfFlowRow]) -> [Row] {
        raw.compactMap { r in
            TrafficResolution(rawValue: Int(r.resolution)).map { Row(resolution: $0, start: Int(r.start), flow: r.flow, received: r.received, sent: r.sent, opened: r.opened) }
        }
    }

    static func rows(_ bytes: [UInt8]) -> [Row] {
        bytes.withUnsafeBytes { bytes in
            let size = MemoryLayout<EngfFlowRow>.stride
            return rows((0..<bytes.count / size).map { bytes.loadUnaligned(fromByteOffset: $0 * size, as: EngfFlowRow.self) })
        }
    }

    public var rowCount: Int { engf_flows_row_count(store) }
    public var hasDirtyRows: Bool { engf_flows_dirty_count(store) > 0 }

    public func markDirty(_ rows: [Row]) {
        guard !rows.isEmpty else { return }
        let raw = rows.map { EngfFlowRow(resolution: UInt32($0.resolution.rawValue), opened: $0.opened, start: Int64($0.start), flow: $0.flow, received: $0.received, sent: $0.sent) }
        engf_flows_mark_dirty(store, raw, raw.count)
    }

    public func prune(before cutoffs: [TrafficResolution: Int]) {
        for (res, start) in cutoffs { engf_flows_prune(store, UInt32(res.rawValue), Int64(start)) }
    }

    public func remove(ids: [String]) {
        let keys = ids.map(Self.key)
        engf_flows_remove(store, keys, keys.count)
    }

    public func removeAll() { engf_flows_clear(store) }

    public func sums(_ resolution: TrafficResolution, from first: Date, to end: Date? = nil, flows: [UInt64]) -> [(received: UInt64, sent: UInt64, opened: Int)] {
        var received = [UInt64](repeating: 0, count: flows.count), sent = received, opened = [UInt32](repeating: 0, count: flows.count)
        engf_flows_sums(store, UInt32(resolution.rawValue), Self.seconds(first), end.map(Self.seconds) ?? .max, flows, flows.count, &received, &sent, &opened)
        return flows.indices.map { (received: received[$0], sent: sent[$0], opened: Int(opened[$0])) }
    }

    static func seconds(_ date: Date) -> Int64 {
        let time = date.timeIntervalSince1970
        guard !time.isNaN else { return 0 }
        return Int64(exactly: time.rounded(.towardZero)) ?? (time > 0 ? .max : .min)
    }

    public func split(_ resolution: TrafficResolution, edges: [Date], flows: [UInt64], members: [UInt32], limit: Int) -> Split {
        precondition(flows.count == members.count && limit >= 0)
        let columns = max(0, edges.count - 1)
        let starts = edges.map(Self.seconds)
        var groups = [UInt32](repeating: 0, count: limit)
        var received = [UInt64](repeating: 0, count: (limit + 1) * columns), sent = received
        let found = min(limit, engf_flows_split(store, UInt32(resolution.rawValue), starts, starts.count, flows, members, flows.count, limit, &groups, &received, &sent))
        func series(_ row: Int) -> Series {
            let part = row * columns..<(row + 1) * columns
            return Series(received: Array(received[part]), sent: Array(sent[part]))
        }
        return Split(groups: (0..<found).map { (Int(groups[$0]), series($0)) }, rest: series(found))
    }
}

public struct SeriesStats: Sendable, Hashable {
    public var min: Double, max: Double, last: Double, mean: Double
    public var sum: UInt64

    public init(bytes: [UInt64], seconds: [Double]) {
        let s = engf_series_stats(bytes, seconds, Swift.min(bytes.count, seconds.count))
        (min, max, last, mean, sum) = (s.min, s.max, s.last, s.mean, s.sum)
    }
}
