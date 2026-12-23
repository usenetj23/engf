import Foundation

public struct TrafficCoalescer: Sendable {
    public static let interval: TimeInterval = 1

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

    public init() {}

    public var count: Int { traffic.count + samples.count }
    public var isEmpty: Bool { traffic.isEmpty && samples.isEmpty }

    public mutating func add(_ event: FilterIPC.Event) -> Bool {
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

    public mutating func merge(into batch: [FilterIPC.Event], releasingAll: Bool) -> [FilterIPC.Event] {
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
