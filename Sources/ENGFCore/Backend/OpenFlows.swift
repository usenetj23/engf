import ENGFRust
import Foundation

public final class OpenFlows<Item, Waiting>: @unchecked Sendable {
    public enum Opening: UInt8, Sendable {
        case open
        case closed
        case stale
    }

    public enum Step: Sendable, Equatable {
        case pass(Int)
        case letGo
        case drop
    }

    public enum Look: Sendable, Equatable {
        case step(Step)
        case inspection
        case serverName
        case judgement
        case lookup
        case rest
    }

    public struct Peer: Sendable {
        var pid: Int32, ip: String, port: UInt16
        public init(pid: Int32, ip: String, port: UInt16) { (self.pid, self.ip, self.port) = (pid, ip, port) }
    }

    public struct Report {
        public var item: Item
        public var received: UInt64, sent: UInt64
        public var isTraffic: Bool
        public var ends: Bool
    }

    private static var batch: Int { 512 }

    let flows: OpaquePointer
    private let routeLimit: Int
    private var items: [UUID: Item] = [:]
    private var slots: [UUID: InspectionSlot] = [:]
    private var names: [UUID: ServerNameReader] = [:]
    private var routes: [UUID: RouteOutcome] = [:]
    var waiting: [UUID: Waiting] = [:]

    public init(capacity: Int = FilterLimits.trackedFlows, closedLimit: Int = FilterLimits.closedFlows, routeLimit: Int = FilterLimits.routeNotes,
                inspected: Int = FilterLimits.inspectedFlows, queries: Int = FilterLimits.queriesPerFlow, held: Int = FilterLimits.heldFlows,
                remembered: Int = FilterLimits.captureAccessDedup) {
        self.routeLimit = routeLimit
        flows = engf_open_flows_new(EngfFlowLimits(open: max(1, capacity), idle_age: 600, closed: max(1, closedLimit), peers: 8_192, peer_lifetime: 300,
                                                   inspected: max(0, inspected), queries: max(1, queries), refused: 1_024,
                                                   held: max(0, held), remembered: max(1, remembered)))
    }

    deinit { engf_open_flows_free(flows) }

    public func rulesChanged() { step(0, EngfFlowId(high: 0, low: 0)) }

    public func judge(_ id: UUID) { step(1, id.halves) }

    public func open(_ id: UUID, _ item: Item, peer: Peer?, isHeld: Bool = false, now: TimeInterval, date: Date, clock: TimeInterval) -> (Opening, gone: [(id: UUID, item: Item, tell: Bool)]) {
        let opening = Self.withPeer(peer) { engf_open_flows_open(flows, id.halves, $0, isHeld, now, date.timeIntervalSinceReferenceDate, clock) }
        let result = Opening(rawValue: opening) ?? .stale
        guard result == .open else { return (result, []) }
        let gone = takeGone()
        sweep(id)
        items[id] = item
        return (result, gone)
    }

    public subscript(id: UUID) -> Item? { isOpen(id) ? items[id] : nil }
    public func isOpen(_ id: UUID) -> Bool { step(4, id.halves) }
    public func lookThrough() -> [(id: UUID, item: Item)] {
        rulesChanged()
        return all
    }
    var all: [(id: UUID, item: Item)] { items.compactMap { isOpen($0.key) ? ($0.key, $0.value) : nil } }

    public func start(_ id: UUID, now: TimeInterval, outbound: Bool) { engf_open_flows_start(flows, id.halves, now, outbound) }
    public func counts(_ id: UUID, outbound: Bool) -> Bool { step(outbound ? 6 : 5, id.halves) }


    public func look(_ id: UUID, offset: Int, count: Int, outbound: Bool, now: TimeInterval) -> Look {
        let answer = engf_open_flows_look(flows, id.halves, Self.data(offset, count, outbound), now, false)
        switch answer {
        case -4: return .inspection
        case -5: return .serverName
        case -6: return .judgement
        case -7: return .lookup
        case ..<(-2): return .rest
        default: return .step(step(answer, id))
        }
    }

    public func pass(_ id: UUID, offset: Int, count: Int, outbound: Bool, now: TimeInterval) -> Step {
        step(engf_open_flows_look(flows, id.halves, Self.data(offset, count, outbound), now, true), id)
    }

    private static func data(_ offset: Int, _ count: Int, _ outbound: Bool) -> EngfFlowData {
        EngfFlowData(offset: Int64(offset), count: Int64(count), outbound: outbound)
    }

    private func step(_ answer: Int64, _ id: UUID) -> Step {
        guard answer < 0 else { return .pass(Int(answer)) }
        if answer == -1 { return .letGo }
        sweep(id)
        return .drop
    }

    public func rest(_ id: UUID, relays: Bool) -> FlowRest {
        let rest = FlowRest(rawValue: engf_open_flows_rest(flows, id.halves, relays)) ?? .refused
        if rest == .refused { sweep(id) }
        return rest
    }

    public func readers(of id: UUID) -> FlowReaders { FlowReaders(rawValue: engf_open_flows_reading(flows, id.halves)) }

    public func inspect(_ id: UUID, readsName: Bool) -> Bool {
        guard step(readsName ? 12 : 11, id.halves) else { return false }
        slots[id] = InspectionSlot()
        return true
    }

    public func inspection(of id: UUID) -> (item: Item, slot: InspectionSlot, readsName: Bool)? {
        guard let slot = slots[id], let item = items[id] else { return nil }
        return (item, slot, readers(of: id).contains(.inspectedForName))
    }

    public func endInspection(_ id: UUID) {
        step(15, id.halves)
        sweep(id)
    }

    public func readName(_ id: UUID) { if step(13, id.halves) { names[id] = ServerNameReader() } }
    public func nameReader(of id: UUID) -> (item: Item, reader: ServerNameReader)? {
        guard let reader = names[id], let item = items[id] else { return nil }
        return (item, reader)
    }
    public func nameWasRead(_ id: UUID, _ reader: ServerNameReader, needsMore: Bool) -> Bool {
        guard step(needsMore ? 16 : 17, id.halves) else { sweep(id); return false }
        names[id] = reader
        return true
    }

    public func readLookups(_ id: UUID) { step(14, id.halves) }
    public func asked(_ id: UUID, _ query: DNSQuery) { _ = lookup(id, query.id, query.name, isAnswer: false) }
    public func isAnswer(_ id: UUID, _ query: UInt16, name: String) -> Bool { lookup(id, query, name, isAnswer: true) }

    private func lookup(_ id: UUID, _ query: UInt16, _ name: String, isAnswer: Bool) -> Bool {
        var name = name
        return name.withUTF8 { engf_open_flows_lookup(flows, id.halves, query, $0.baseAddress, $0.count, isAnswer) }
    }

    private func sweep(_ id: UUID) {
        guard slots[id] != nil || names[id] != nil else { return }
        let readers = readers(of: id)
        if !readers.contains(.inspected) { slots[id] = nil }
        if !readers.contains(.named) { names[id] = nil }
    }



    public func admit(_ id: UUID, clock: TimeInterval) -> Bool { admission(0, id, clock) }
    public func awaitsProxy(_ id: UUID) -> Bool { admission(1, id) }
    public func proxyTakes(_ id: UUID) -> Bool { admission(2, id) }
    public func proxyDeclines(_ id: UUID, clock: TimeInterval) -> Bool { admission(3, id, clock) }
    public func forgetAdmission(_ id: UUID) { _ = admission(4, id) }
    public var hasAdmissions: Bool { engf_open_flows_admission(flows, 5, EngfFlowId(high: 0, low: 0), 0) }

    public func overdue(clock: TimeInterval) -> [(id: UUID, item: Item)] {
        let pending = sizes.awaitingProxy
        let late = [EngfFlowId](unsafeUninitializedCapacity: pending) { $1 = engf_open_flows_overdue(flows, clock, $0.baseAddress, pending) }
        return late.compactMap { half in items[UUID(half)].map { (UUID(half), $0) } }
    }

    public func clearLate(_ id: UUID) { step(18, id.halves) }

    private func admission(_ step: UInt8, _ id: UUID, _ clock: TimeInterval = 0) -> Bool { engf_open_flows_admission(flows, step, id.halves, clock) }


    public func report(_ id: UUID, totalIn: UInt64, totalOut: UInt64, closing: Bool, now: TimeInterval, date: Date) -> Report? {
        let added = engf_open_flows_report(flows, id.halves, totalIn, totalOut, closing, now, date.timeIntervalSinceReferenceDate)
        let item = items[id]
        if closing { routes[id] = nil; sweep(id) }
        _ = takeGone()
        guard added.known, let item else { return nil }
        return Report(item: item, received: added.received, sent: added.sent, isTraffic: added.traffic, ends: added.closed)
    }

    public func cut(_ id: UUID) -> Item? {
        defer { sweep(id) }
        return step(2, id.halves) ? items[id] : nil
    }
    public func isCut(_ id: UUID) -> Bool { step(7, id.halves) }
    public func mayPass(_ id: UUID) -> Bool {
        let may = step(9, id.halves)
        if !may { sweep(id) }
        return may
    }

    @discardableResult
    public func drop(_ id: UUID, hadData: Bool = false) -> Item? {
        let tell = step(hadData ? 10 : 3, id.halves)
        sweep(id)
        routes[id] = nil
        let item = items.removeValue(forKey: id)
        return tell ? item : nil
    }

    public func postpone(_ id: UUID) -> Bool {
        items[id] = nil
        let isClosed = step(8, id.halves)
        sweep(id)
        if isClosed { routes[id] = nil }
        return isClosed
    }

    public func noteRoute(_ id: UUID, _ outcome: RouteOutcome) -> Item? {
        if let item = self[id] { return item }
        if routes.count >= routeLimit { routes.removeAll() }
        routes[id] = outcome
        return nil
    }

    public func takeRoute(_ id: UUID) -> RouteOutcome? { routes.removeValue(forKey: id) }

    public func isReply(_ peer: Peer, at date: Date) -> Bool {
        Self.withPeer(peer) { $0.map { engf_open_flows_is_reply(flows, $0, date.timeIntervalSinceReferenceDate) } ?? false }
    }

    public var sizes: (open: Int, counted: Int, overCapacity: Int, judged: Int, talks: Int, read: Int, awaitingProxy: Int, held: Int) {
        var sizes = [0, 0, 0, 0, 0, 0, 0, 0]
        engf_open_flows_sizes(flows, &sizes)
        return (sizes[0], sizes[1], sizes[2], sizes[3], sizes[4], sizes[5], sizes[6], sizes[7])
    }

    public func isKept(_ id: UUID) -> Bool { items[id] != nil || routes[id] != nil }
    var kept: Int { items.count }
    var keptReadings: Int { slots.count + names.count }

    @discardableResult
    private func step(_ step: UInt8, _ id: EngfFlowId) -> Bool { engf_open_flows_step(flows, step, id) }

    private static func withPeer<T>(_ peer: Peer?, _ body: (UnsafePointer<EngfFlowPeer>?) -> T) -> T {
        guard var peer else { return body(nil) }
        return peer.ip.withUTF8 { text in
            withUnsafePointer(to: EngfFlowPeer(address: text.baseAddress, length: text.count, pid: peer.pid, port: peer.port)) { body($0) }
        }
    }

    private func takeGone() -> [(id: UUID, item: Item, tell: Bool)] {
        guard engf_open_flows_gone(flows, nil, 0) > 0 else { return [] }
        var gone: [(id: UUID, item: Item, tell: Bool)] = []
        var some = [EngfGoneFlow](repeating: EngfGoneFlow(id: EngfFlowId(high: 0, low: 0), tell: false), count: Self.batch)
        while true {
            let left = engf_open_flows_gone(flows, &some, some.count)
            for flow in some.prefix(left) {
                let id = UUID(flow.id)
                routes[id] = nil
                sweep(id)
                if let item = items.removeValue(forKey: id) { gone.append((id, item, flow.tell)) }
            }
            if left <= some.count { return gone }
        }
    }
}

public enum AdmissionClock {
    public static var now: TimeInterval { TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000 }
}

extension UUID {
    var halves: EngfFlowId {
        withUnsafeBytes(of: uuid) {
            EngfFlowId(high: UInt64(bigEndian: $0.loadUnaligned(as: UInt64.self)), low: UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: 8, as: UInt64.self)))
        }
    }

    init(_ halves: EngfFlowId) {
        self = withUnsafeBytes(of: (halves.high.bigEndian, halves.low.bigEndian)) { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
    }

    init(high: UInt64, low: UInt64) { self.init(EngfFlowId(high: high, low: low)) }
}
