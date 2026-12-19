import Foundation
import ENGFCore

extension MonitorViewModel {
    static let longList = 200
    private static let longListFactor = 4
    static let largestSeededGroup = 50

    static func interval(_ base: Duration, shownRows: Int) -> Duration {
        shownRows > longList ? base * longListFactor : base
    }

    static func offersCollapseAll(_ groups: [MonitorRow], open: Set<String>) -> Bool {
        let shown = groups.filter(\.isGroup)
        guard shown.contains(where: { open.contains($0.id) }) else { return false }
        return groupsToOpen(shown, alreadyOpen: open).isEmpty
    }

    static func groupsToOpen(_ groups: [MonitorRow], alreadyOpen: Set<String>) -> [String] {
        var rows = groups.filter { $0.isGroup && alreadyOpen.contains($0.id) }.reduce(0) { $0 + $1.servers.count }
        var open: [String] = []
        for g in groups where g.isGroup && !alreadyOpen.contains(g.id) {
            guard rows + g.servers.count <= openRowBudget else { break }
            rows += g.servers.count
            open.append(g.id)
        }
        return open
    }

    static let shownServersPerGroup = 200
    static let shownFlatRows = 1000
    static let openRowBudget = 1000

    static func capped(_ rows: [MonitorRow], grouping: ConnectionGrouping, keeping kept: String? = nil) -> [MonitorRow] {
        if grouping == .flat {
            guard rows.count > shownFlatRows else { return rows }
            let cut = Array(rows.prefix(shownFlatRows))
            guard let kept, !cut.contains(where: { $0.id == kept }), let row = rows.first(where: { $0.id == kept }) else { return cut }
            return cut + [row]
        }
        return rows.map { row in
            guard row.servers.count > shownServersPerGroup else { return row }
            var cut = row
            cut.servers = Array(row.servers.prefix(shownServersPerGroup))
            if let kept, !cut.servers.contains(where: { $0.id == kept }), let server = row.servers.first(where: { $0.id == kept }) {
                cut.servers.append(server)
            }
            return cut
        }
    }

    static func listeningSocket(_ socket: ListeningSocket, matches query: ConnectionQuery) -> Bool {
        query.isEmpty || query.alternatives.contains { $0.allSatisfy { term in
            let matched: Bool
            switch term.field {
            case nil: matched = [socket.app.name, "\(socket.address):\(socket.port)", "listen"].contains { $0.localizedCaseInsensitiveContains(term.value) }
            case .app: matched = socket.app.name.localizedCaseInsensitiveContains(term.value)
            case .port: matched = String(socket.port) == term.value
            default: matched = false
            }
            return term.isNegated ? !matched : matched
        } }
    }

    static func matchesFocus(_ ref: AppRef, _ app: AppIdentity) -> Bool {
        ref.isSameApp(as: app.ref()) || ref.coversVersion(of: app.ref())
    }
}
