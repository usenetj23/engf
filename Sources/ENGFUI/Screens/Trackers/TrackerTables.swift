import SwiftUI
import ENGFCore

struct TrackerTables {
    let model: AppModel

    func apps(_ rows: [TrackerAppRow], selection: Binding<Set<String>>) -> some View {
        let columns: [OutlineColumn<TrackerAppRow>] = [
            blockColumn,
            OutlineColumn(id: "application", title: "Application", ideal: 200, min: 130, order: KeyPathComparator(\.app.name)) { row in
                CellContent(parts: [CellContent.icon(row.app, size: 20), .text(row.app.name)], help: row.app.name)
            },
            Self.count(\.trackerCount, id: "trackers", title: "Trackers"),
            Self.names(\.companies, id: "companies", title: "Companies"),
            Self.count(\.connections, id: "connections", title: "Connections", ideal: 112),
            Self.count(\.blocked, id: "blocked", title: "Blocked", highlight: NSColor(Theme.denied)),
            Self.lastSeen(\.lastSeen),
        ]
        return ListTable(rows, name: "trackers.apps", label: "Applications that contacted trackers", columns: columns, fill: "companies",
                         sortedBy: KeyPathComparator(\.connections, order: .reverse), selection: selection,
                         perform: { [model] _, row in model.setTrackersBlocked(!model.trackerBlocking(for: row.app).isOn, for: row.app) })
    }

    func companies(_ rows: [TrackerCompanyRow], selection: Binding<Set<String>>) -> some View {
        let columns: [OutlineColumn<TrackerCompanyRow>] = [
            OutlineColumn(id: "company", title: "Company", ideal: 170, min: 120, order: KeyPathComparator(\.id)) { row in
                .text(row.id, help: row.id)
            },
            Self.names(\.trackers, id: "trackers", title: "Trackers"),
            Self.count(\.appCount, id: "apps", title: "Apps", ideal: 56),
            Self.count(\.connections, id: "connections", title: "Connections", ideal: 112),
            Self.count(\.blocked, id: "blocked", title: "Blocked", highlight: NSColor(Theme.denied)),
            Self.lastSeen(\.lastSeen),
        ]
        return ListTable(rows, name: "trackers.companies", label: "Tracker companies", columns: columns, fill: "trackers",
                         sortedBy: KeyPathComparator(\.connections, order: .reverse), selection: selection)
    }

    private var blockColumn: OutlineColumn<TrackerAppRow> {
        OutlineColumn(id: "block", title: "Block", ideal: 48, min: 48, order: nil) { [model] row in
            let state = model.trackerBlocking(for: row.app)
            let help = TrackerBlockSwitch.help(state, row.app)
            if state.blockable == 0 { return CellContent(help: help) }
            return .checkbox(state.isOn, CellContent.Action(id: "block", label: TrackerBlockSwitch.title), help: help)
        }
    }

    private static func count<Row>(_ value: any KeyPath<Row, Int> & Sendable, id: String, title: String, ideal: CGFloat = 68,
                                   highlight: NSColor? = nil) -> OutlineColumn<Row> {
        OutlineColumn(id: id, title: title, ideal: ideal, isTrailing: true, order: KeyPathComparator(value)) { row in
            let number = row[keyPath: value]
            let color: NSColor = if let highlight { number > 0 ? highlight : .secondaryLabelColor } else { .labelColor }
            return .number(Formatting.count(number), color: color)
        }
    }

    private static func names<Row>(_ value: KeyPath<Row, String>, id: String, title: String) -> OutlineColumn<Row> {
        OutlineColumn(id: id, title: title, ideal: 220, min: 100, order: nil) { row in
            let text = row[keyPath: value]
            return .text(text, color: .secondaryLabelColor, help: text)
        }
    }

    private static func lastSeen<Row>(_ value: any KeyPath<Row, Date> & Sendable) -> OutlineColumn<Row> {
        OutlineColumn(id: "lastSeen", title: "Last Seen", ideal: 96, min: 70, order: KeyPathComparator(value)) { row in
            .text(Formatting.relativeTime(from: row[keyPath: value]), color: .secondaryLabelColor)
        }
    }
}

nonisolated struct TrackerAppRow: Identifiable, Sendable {
    let id: String
    let app: AppIdentity
    let trackerCount: Int
    let companies: String
    let connections: Int
    let blocked: Int
    let lastSeen: Date

    init(_ entry: AppTrackers) {
        id = entry.id
        app = entry.app
        trackerCount = entry.trackerCount
        companies = entry.companies.joined(separator: ", ")
        connections = entry.connections
        blocked = entry.blocked
        lastSeen = entry.lastSeen
    }
}

nonisolated struct TrackerCompanyRow: Identifiable, Sendable {
    let id: String
    let trackers: String
    let appCount: Int
    let connections: Int
    let blocked: Int
    let lastSeen: Date

    init(_ entry: CompanyTrackers) {
        id = entry.company
        trackers = entry.trackers.joined(separator: ", ")
        appCount = entry.appCount
        connections = entry.connections
        blocked = entry.blocked
        lastSeen = entry.lastSeen
    }
}
