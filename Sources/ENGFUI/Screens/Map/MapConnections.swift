import ENGFCore
import SwiftUI

struct MapConnectionsCard: View {
    let placeName: String?, selection: MapSelection
    let rows: [Connection]
    @Binding var isExpanded: Bool
    let onShowInMonitor: (Connection) -> Void

    @State private var selectedRow: Connection.ID?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { titleBar; if isExpanded { Divider(); listing.frame(maxHeight: .infinity) } }
        .mapCardSurface()
        .onChange(of: selection) { selectedRow = nil }
    }

    private var title: String {
        guard let placeName else { return tr("Connections") }
        return tr("Connections to \(placeName)")
    }

    private var target: Connection? { selectedRow.flatMap { id in rows.first { $0.id == id } } ?? rows.first }

    private var hasCities: Bool {
        guard selection.cityID == nil else { return false }
        return rows.contains { $0.endpoint.geo?.hasCity == true }
    }

    private var titleBar: some View {
        let state = isExpanded ? (help: tr("Hide the connections panel"), hint: tr("Hides the connections panel"), value: tr("Expanded"))
                               : (help: tr("Show the connections panel"), hint: tr("Shows the connections panel"), value: tr("Collapsed"))
        return HStack(spacing: Theme.Spacing.s) {
            Button(action: toggle) {
                HStack(spacing: Theme.Spacing.row) {
                    Image(systemName: "chevron.right").font(.egBadge).foregroundStyle(.secondary)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0)).frame(width: 12)
                    Text(title).font(.egSectionTitle)
                    if !isExpanded && !rows.isEmpty {
                        Text(Formatting.count(rows.count)).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(state.help)
            .accessibilityLabel(title).accessibilityValue(state.value).accessibilityHint(state.hint)
            Spacer()
            Button(tr("Show in Network Monitor"), action: showTarget)
                .help(tr("Open the selected connection (or the busiest one) in the Network Monitor")).buttonStyle(.link).disabled(target == nil)
        }
        .padding(.horizontal, Theme.Spacing.l)
        .padding(.vertical, Theme.Spacing.s)
    }

    private func toggle() { withAnimation(.smooth(duration: 0.25)) { isExpanded.toggle() } }

    private func showTarget() { target.map(onShowInMonitor) }

    @ViewBuilder private var listing: some View {
        if selection.countryCode == nil {
            Self.note(tr("Nothing selected"), symbol: "hand.tap", tr("Click a country or pin on the map to see its connections."))
        } else if rows.isEmpty {
            Self.note(tr("No connections"), symbol: "network.slash", placeName.map { tr("No connections to \($0) match the current filters.") } ?? tr("No connections to this place match the current filters."))
        } else {
            rowsTable
        }
    }

    private static func note(_ title: String, symbol: String, _ detail: String) -> some View {
        ContentUnavailableView(title, systemImage: symbol, description: Text(detail)).frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var rowsTable: some View {
        ListTable(rows, name: "mapConnections", label: title, columns: [
            OutlineColumn(id: "application", title: tr("Application"), ideal: 160, min: 110, order: KeyPathComparator(\.app.name)) { CellContent(parts: [CellContent.icon($0.app, size: 18), .text($0.app.name)], help: $0.app.name) },
            OutlineColumn(id: "server", title: tr("Server"), ideal: 240, min: 120, order: KeyPathComparator(\.endpoint.displayHost)) {
                CellContent(parts: [.text($0.endpoint.displayHost)], truncatesMiddle: true, help: $0.endpoint.displayHost)
            },
            OutlineColumn(id: "city", title: tr("City"), ideal: 100, min: 64, isAvailable: hasCities, order: nil) { c in
                c.endpoint.geo.flatMap { $0.hasCity ? .text($0.city, color: .secondaryLabelColor) : nil } ?? .text(tr("Unknown"), color: .tertiaryLabelColor)
            },
            OutlineColumn(id: "connections", title: tr("Connections"), ideal: 90, min: 76, isTrailing: true, order: KeyPathComparator(\.connectionCount)) { .number(Formatting.count($0.connectionCount)) },
            OutlineColumn(id: "data", title: tr("Data"), ideal: 76, min: 56, isTrailing: true, order: nil) { .number(Formatting.bytes($0.bytesSent + $0.bytesReceived), color: .secondaryLabelColor) },
            OutlineColumn(id: "rule", title: tr("Rule"), ideal: 44, order: nil) { c in
                CellContent(parts: [.symbol(c.verdict.action.symbolName, color: NSColor(c.verdict.action == .allow ? Theme.allowed : Theme.denied))], label: c.verdict.action == .allow ? tr("Allowed") : tr("Blocked"))
            },
        ], fill: "server", selection: $selectedRow.asSet(), hasBackground: false, open: onShowInMonitor) { ids in
            if let picked = rows.first(where: { ids.contains($0.id) }) {
                Button(tr("Show in Network Monitor")) { onShowInMonitor(picked) }
                Divider()
                ViewScopeItems(app: picked.app, country: picked.endpoint.geo)
            }
        }
    }
}
