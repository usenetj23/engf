import Foundation

public struct PeriodEntry: Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var bytes: UInt64
    public var connections: Int
    public init(id: String, name: String, bytes: UInt64, connections: Int) {
        self.id = id; self.name = name; self.bytes = bytes; self.connections = connections
    }
}

public struct PeriodAggregate: Sendable, Hashable {
    public var interval: DateInterval
    public var totals: TrafficTotals
    public var apps: [String: PeriodEntry]
    public var hosts: [String: PeriodEntry]
    public var countries: [String: PeriodEntry]

    public init(interval: DateInterval, totals: TrafficTotals = TrafficTotals(), apps: [String: PeriodEntry] = [:],
                hosts: [String: PeriodEntry] = [:], countries: [String: PeriodEntry] = [:]) {
        self.interval = interval; self.totals = totals; self.apps = apps; self.hosts = hosts; self.countries = countries
    }

    public var isEmpty: Bool { totals == TrafficTotals() && apps.isEmpty && hosts.isEmpty && countries.isEmpty }

    public static func make(interval: DateInterval, resolution: TrafficResolution, ledger: TrafficLedger, connections: [Connection],
                            showLocations: Bool) -> PeriodAggregate {
        let from = Int(interval.start.timeIntervalSince1970), to = Int(interval.end.timeIntervalSince1970)
        var perApp: [String: TrafficLedger.Cell] = [:]
        var total = TrafficLedger.Cell()
        for (start, byApp) in ledger.rowsByStart(resolution) where start >= from && start < to {
            for (id, cell) in byApp { perApp[id, default: TrafficLedger.Cell()].add(cell); total.add(cell) }
        }
        var aggregate = PeriodAggregate(interval: interval,
                                        totals: TrafficTotals(bytesIn: total.bytesIn, bytesOut: total.bytesOut, connections: total.connections, denied: total.denied))
        for (id, cell) in perApp where cell != TrafficLedger.Cell() {
            aggregate.apps[id] = PeriodEntry(id: id, name: ledger.apps[id]?.name ?? id, bytes: cell.bytesIn &+ cell.bytesOut, connections: cell.connections)
        }
        for c in connections where c.lastSeen >= interval.start && c.lastSeen < interval.end {
            let bytes = c.bytesSent &+ c.bytesReceived
            let host = c.endpoint.displayHost
            aggregate.hosts[host, default: PeriodEntry(id: host, name: host, bytes: 0, connections: 0)].add(bytes: bytes, connections: c.connectionCount)
            if showLocations, let geo = c.endpoint.geo, !geo.isLocal {
                aggregate.countries[geo.countryCode, default: PeriodEntry(id: geo.countryCode, name: geo.country, bytes: 0, connections: 0)]
                    .add(bytes: bytes, connections: c.connectionCount)
            }
        }
        return aggregate
    }
}

extension PeriodEntry {
    mutating func add(bytes: UInt64, connections: Int) { self.bytes &+= bytes; self.connections += connections }
}
