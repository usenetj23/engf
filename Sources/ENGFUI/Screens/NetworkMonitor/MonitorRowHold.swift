import SwiftUI
import ENGFCore

struct HeldRowOrder {
    struct Listing: Equatable {
        var grouping: ConnectionGrouping
        var range: TrafficRange
        var span: DateInterval?
        var filters: MonitorFilter
        var term: String
        var sortOrder: [KeyPathComparator<MonitorRow>]
        var scope: ViewScope
    }

    private(set) var listing: Listing?
    private var shown: [MonitorRow] = []

    mutating func remember(_ rows: [MonitorRow], for listing: Listing) {
        self.listing = listing
        shown = rows
    }

    func holding(_ rows: [MonitorRow]) -> [MonitorRow] {
        var serversBefore: [String: [MonitorRow]] = [:]
        for row in shown where serversBefore[row.id] == nil { serversBefore[row.id] = row.servers }
        return Self.reordered(rows, like: shown).map { row in
            guard let before = serversBefore[row.id] else { return row }
            var held = row
            held.servers = Self.reordered(row.servers, like: before)
            return held
        }
    }

    private static func reordered(_ rows: [MonitorRow], like earlier: [MonitorRow]) -> [MonitorRow] {
        var place: [String: Int] = [:]
        place.reserveCapacity(earlier.count)
        for (index, row) in earlier.enumerated() { place[row.id] = index }
        var kept: [(place: Int, row: MonitorRow)] = []
        var appended: [MonitorRow] = []
        for row in rows {
            if let at = place[row.id] { kept.append((at, row)) } else { appended.append(row) }
        }
        kept.sort { $0.place < $1.place }
        return kept.map(\.row) + appended
    }
}
