import ENGFRust
import Foundation

public final class ConnectionSums: @unchecked Sendable {
    public enum Property: UInt32, Sendable {
        case all, app
        case peer
        case place, country
        case port, address
    }

    public struct Period {
        let traffic: FlowTraffic
        let resolution: TrafficResolution
        let start: Date
        let end: Date?
        let countsOpenings: Bool

        public init(_ traffic: FlowTraffic, _ resolution: TrafficResolution, from start: Date, to end: Date? = nil, countsOpenings: Bool) {
            self.traffic = traffic; self.resolution = resolution; self.start = start; self.end = end; self.countsOpenings = countsOpenings
        }
    }

    public struct Sum: Sendable {
        public var sample: Connection
        public var firstSeen: Date, lastSeen: Date
        public var lastActive: Date
        public var bytesSent: UInt64, bytesReceived: UInt64
        public var connections: Int, denied: Int
        public var flows: Int
        public var applications: Int
        public var isLocal: Bool
        public var bytes: UInt64 { bytesSent &+ bytesReceived }
    }

    let list: ConnectionList
    let selection: OpaquePointer?

    public init(_ list: ConnectionList, in totals: ConnectionTotals, period: Period? = nil) {
        self.list = list
        let keys = list.keys
        let start = EngfPeriodStart(start: Int64((period?.start ?? .distantPast).timeIntervalSince1970), end: Int64((period?.end ?? .distantPast).timeIntervalSince1970),
                                    reference: (period?.start ?? .distantPast).timeIntervalSinceReferenceDate,
                                    resolution: UInt32(period?.resolution.rawValue ?? 0), counted: period?.countsOpenings ?? false, closed: period?.end != nil)
        selection = engf_selection_new(totals.handle, keys, keys.count, period?.traffic.handle, start)
    }

    public convenience init(_ connections: some Sequence<Connection>) {
        let list = ConnectionList(connections), totals = ConnectionTotals()
        totals.put(list)
        self.init(list, in: totals)
    }

    deinit { engf_selection_free(selection) }

    public func refused() -> [Int] {
        var refused = [UInt64](repeating: 0, count: list.count)
        engf_selection_refused(selection, &refused, refused.count)
        return refused.map(Int.init(clamping:))
    }

    public func by(_ first: Property, _ second: Property = .all, skipsLoopback: Bool = false) -> [Sum] {
        let room = list.count
        let found = [EngfSelectionSum](unsafeUninitializedCapacity: room) { buffer, filled in
            filled = min(room, engf_selection_by(selection, first.rawValue, second.rawValue, skipsLoopback, buffer.baseAddress, room))
        }
        return found.map { s in
            Sum(sample: list[list.startIndex + Int(s.sample)], firstSeen: Date(timeIntervalSinceReferenceDate: s.first),
                lastSeen: Date(timeIntervalSinceReferenceDate: s.last), lastActive: s.active.isFinite ? Date(timeIntervalSinceReferenceDate: s.active) : .distantPast,
                bytesSent: s.sent, bytesReceived: s.received, connections: Int(clamping: s.count), denied: Int(clamping: s.denied),
                flows: Int(clamping: s.flows), applications: Int(s.apps), isLocal: s.local)
        }
    }
}
