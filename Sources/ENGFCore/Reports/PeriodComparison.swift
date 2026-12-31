import Foundation

public enum ChangeKind: String, Sendable, Hashable, CaseIterable {
    case new, gone, grew, shrank, unchanged
    public var title: String {
        switch self { case .new: tr("New"); case .gone: tr("Gone"); case .grew: tr("Grew"); case .shrank: tr("Shrank"); case .unchanged: tr("Unchanged") }
    }
}

public struct EntityChange: Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var kind: ChangeKind
    public var bytesBefore: UInt64
    public var bytesNow: UInt64
    public var connectionsBefore: Int
    public var connectionsNow: Int

    public var bytesDelta: Int64 { Int64(clamping: bytesNow) &- Int64(clamping: bytesBefore) }
    public var connectionsDelta: Int { connectionsNow - connectionsBefore }
    public var bytesPercent: Double? { bytesBefore == 0 ? nil : Double(bytesDelta) / Double(bytesBefore) * 100 }
    public var connectionsPercent: Double? { connectionsBefore == 0 ? nil : Double(connectionsDelta) / Double(connectionsBefore) * 100 }

    public init(id: String, name: String, bytesBefore: UInt64, bytesNow: UInt64, connectionsBefore: Int, connectionsNow: Int) {
        self.id = id; self.name = name
        self.bytesBefore = bytesBefore; self.bytesNow = bytesNow
        self.connectionsBefore = connectionsBefore; self.connectionsNow = connectionsNow
        let before = bytesBefore > 0 || connectionsBefore > 0, now = bytesNow > 0 || connectionsNow > 0
        if !before { kind = .new } else if !now { kind = .gone } else {
            let d = bytesNow == bytesBefore ? Int64(connectionsNow - connectionsBefore) : Int64(clamping: bytesNow) &- Int64(clamping: bytesBefore)
            kind = d > 0 ? .grew : (d < 0 ? .shrank : .unchanged)
        }
    }
}

public struct DimensionChanges: Sendable, Hashable {
    public var changes: [EntityChange]
    public init(changes: [EntityChange] = []) { self.changes = changes }

    public func list(_ kind: ChangeKind) -> [EntityChange] {
        let of = changes.filter { $0.kind == kind }
        switch kind {
        case .new: return of.sorted { $0.bytesNow != $1.bytesNow ? $0.bytesNow > $1.bytesNow : Self.byConnections($0, $1) }
        case .gone: return of.sorted { $0.bytesBefore != $1.bytesBefore ? $0.bytesBefore > $1.bytesBefore : Self.byConnections($0, $1) }
        case .grew, .shrank, .unchanged:
            return of.sorted {
                let a = $0.bytesDelta.magnitude, b = $1.bytesDelta.magnitude
                return a != b ? a > b : Self.byConnections($0, $1)
            }
        }
    }
    public var new: [EntityChange] { list(.new) }
    public var gone: [EntityChange] { list(.gone) }
    public var grew: [EntityChange] { list(.grew) }
    public var shrank: [EntityChange] { list(.shrank) }

    public var sorted: [EntityChange] {
        changes.sorted {
            if ($0.kind == .unchanged) != ($1.kind == .unchanged) { return $1.kind == .unchanged }
            let a = $0.bytesDelta.magnitude, b = $1.bytesDelta.magnitude
            return a != b ? a > b : Self.byConnections($0, $1)
        }
    }

    private static func byConnections(_ a: EntityChange, _ b: EntityChange) -> Bool {
        a.connectionsDelta.magnitude != b.connectionsDelta.magnitude ? a.connectionsDelta.magnitude > b.connectionsDelta.magnitude : a.name < b.name
    }
}

public struct PeriodComparison: Sendable, Hashable {
    public var apps: DimensionChanges
    public var hosts: DimensionChanges
    public var countries: DimensionChanges
    public var hasPrevious: Bool

    public static let empty = PeriodComparison(apps: DimensionChanges(), hosts: DimensionChanges(), countries: DimensionChanges(), hasPrevious: false)

    public static func compare(current: PeriodAggregate, previous: PeriodAggregate) -> PeriodComparison {
        PeriodComparison(apps: changes(current.apps, previous.apps), hosts: changes(current.hosts, previous.hosts),
                         countries: changes(current.countries, previous.countries), hasPrevious: !previous.isEmpty)
    }

    private static func changes(_ now: [String: PeriodEntry], _ before: [String: PeriodEntry]) -> DimensionChanges {
        var list: [EntityChange] = []
        for id in Set(now.keys).union(before.keys) {
            let n = now[id], b = before[id]
            list.append(EntityChange(id: id, name: n?.name ?? b?.name ?? id, bytesBefore: b?.bytes ?? 0, bytesNow: n?.bytes ?? 0,
                                     connectionsBefore: b?.connections ?? 0, connectionsNow: n?.connections ?? 0))
        }
        return DimensionChanges(changes: list)
    }
}

extension PeriodComparison {
    public static func make(period: ComparisonPeriod, now: Date, calendar: Calendar = .current, ledger: TrafficLedger,
                            connections: some Collection<Connection>, showLocations: Bool) -> PeriodComparison {
        let w = period.windows(now: now, calendar: calendar)
        return compare(current: PeriodAggregate.make(interval: w.current, resolution: w.resolution, ledger: ledger, connections: connections, showLocations: showLocations),
                       previous: PeriodAggregate.make(interval: w.previous, resolution: w.resolution, ledger: ledger, connections: connections, showLocations: showLocations))
    }
}
