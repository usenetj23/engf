import Foundation
@testable import ENGFCore

struct TrafficCoalescer: Sendable {
    static let interval: TimeInterval = 1

    private struct Bytes: Sendable {
        var sent: UInt64
        var received: UInt64
        var at: Date

        mutating func add(sent more: UInt64, received moreIn: UInt64, at time: Date) {
            sent = Self.sum(sent, more)
            received = Self.sum(received, moreIn)
            at = max(at, time)
        }

        static func sum(_ a: UInt64, _ b: UInt64) -> UInt64 {
            let (total, overflow) = a.addingReportingOverflow(b)
            return overflow ? .max : total
        }
    }

    private var traffic: [String: Bytes] = [:]
    private var trafficOrder: [String] = []
    private var samples: [String: (app: AppIdentity, bytes: Bytes)] = [:]
    private var sampleOrder: [String] = []

    init() {}

    var count: Int { traffic.count + samples.count }
    var isEmpty: Bool { traffic.isEmpty && samples.isEmpty }

    mutating func add(_ event: FilterIPC.Event) -> Bool {
        switch event {
        case .traffic(let id, let sent, let received, let at):
            if traffic[id] == nil { trafficOrder.append(id) }
            traffic[id, default: Bytes(sent: 0, received: 0, at: at)].add(sent: sent, received: received, at: at)
            return true
        case .sample(let app, let bytesIn, let bytesOut, let at):
            if samples[app.id] == nil { sampleOrder.append(app.id) }
            var entry = samples[app.id] ?? (app, Bytes(sent: 0, received: 0, at: at))
            entry.app = app
            entry.bytes.add(sent: bytesOut, received: bytesIn, at: at)
            samples[app.id] = entry
            return true
        default:
            return false
        }
    }

    mutating func merge(into batch: [FilterIPC.Event], releasingAll: Bool) -> [FilterIPC.Event] {
        var out: [FilterIPC.Event] = []
        out.reserveCapacity(batch.count + (releasingAll ? count : 0))
        var released = false
        for event in batch {
            if case .closed(let id, _) = event, let bytes = traffic.removeValue(forKey: id) {
                released = true
                out.append(.traffic(id: id, bytesSent: bytes.sent, bytesReceived: bytes.received, at: bytes.at))
            }
            out.append(event)
        }
        guard releasingAll else {
            if released { trafficOrder.removeAll { traffic[$0] == nil } }
            return out
        }
        for id in trafficOrder {
            guard let bytes = traffic[id] else { continue }
            out.append(.traffic(id: id, bytesSent: bytes.sent, bytesReceived: bytes.received, at: bytes.at))
        }
        for id in sampleOrder {
            guard let entry = samples[id] else { continue }
            out.append(.sample(app: entry.app, bytesIn: entry.bytes.received, bytesOut: entry.bytes.sent, at: entry.bytes.at))
        }
        traffic.removeAll(keepingCapacity: true)
        trafficOrder.removeAll(keepingCapacity: true)
        samples.removeAll(keepingCapacity: true)
        sampleOrder.removeAll(keepingCapacity: true)
        return out
    }
}

struct HeldNotices: Sendable {
    static let revertLimit = 8
    private var notices: [FilterIPC.Event] = []

    init() {}

    var isEmpty: Bool { notices.isEmpty }

    mutating func keep(_ event: FilterIPC.Event) -> Bool {
        switch event {
        case .configurationFault(let fault):
            notices.removeAll { if case .configurationFault(let old) = $0 { old.kind == fault.kind || (fault.kind == .keyLate && [.keyUnavailable, .unusableSaved].contains(old.kind)) } else { false } }
            notices.append(event)
        case .configurationReverted:
            notices.append(event)
            let reverts = notices.indices.filter { if case .configurationReverted = notices[$0] { true } else { false } }
            if let oldest = reverts.first, reverts.count > Self.revertLimit { notices.remove(at: oldest) }
        default:
            return false
        }
        return true
    }

    mutating func take() -> [FilterIPC.Event] {
        defer { notices.removeAll() }
        return notices
    }
}

struct Announcer: Sendable {
    private var sent: [String: AppIdentity] = [:]
    init() {}

    mutating func reset() { sent.removeAll() }

    mutating func compact(_ batch: [FilterIPC.Event]) -> [FilterIPC.Event] {
        batch.map { event in
            guard case .sample(let app, let bytesIn, let bytesOut, let at) = event else { return event }
            if sent[app.id] == app { return .appSample(appID: app.id, bytesIn: bytesIn, bytesOut: bytesOut, at: at) }
            if sent[app.id] != nil || sent.count < FilterLimits.sampleApps { sent[app.id] = app }
            return event
        }
    }
}

struct ReferenceOutbox {
    var limit = FilterLimits.ipcBuffer
    private(set) var buffer: [FilterIPC.Event] = []
    private var notices = HeldNotices(), samples = Announcer(), traffic = TrafficCoalescer(), releasedAt: TimeInterval = 0

    init(limit: Int = FilterLimits.ipcBuffer) { self.limit = limit }

    private mutating func trim() { if buffer.count >= limit { buffer.removeFirst(buffer.count - limit * 3 / 4) } }

    mutating func add(_ event: FilterIPC.Event, again: Bool = false) {
        if again { buffer.append(event); return }
        if notices.keep(event) {} else if traffic.add(event) {
            if traffic.count >= limit { buffer = traffic.merge(into: buffer, releasingAll: true) }
        } else { buffer.append(event) }
        trim()
    }

    mutating func release(at now: TimeInterval) {
        buffer = traffic.merge(into: buffer, releasingAll: true)
        trim()
        releasedAt = now
    }

    mutating func newApp() { samples.reset() }
    var waits: Bool { !traffic.isEmpty }

    mutating func take(at now: TimeInterval) -> [FilterIPC.Event] {
        let all = now - releasedAt >= TrafficCoalescer.interval
        if all { releasedAt = now }
        buffer = traffic.merge(into: buffer, releasingAll: all)
        defer { buffer = [] }
        return samples.compact(notices.take() + buffer)
    }
}
