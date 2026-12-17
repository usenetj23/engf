import SwiftUI
import ENGFCore

struct MapConnectionsCard: View {
    let placeName: String?
    let rows: [Connection]
    let selection: MapSelection
    let onShowInMonitor: (Connection) -> Void
    @Binding var isExpanded: Bool

    @State private var selectedRow: Connection.ID?

    private var hasCities: Bool { selection.cityID == nil && rows.contains { $0.endpoint.geo?.hasCity == true } }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            if isExpanded {
                Divider()
                content
            }
        }
        .background(Theme.cardBackground, in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous).strokeBorder(Theme.hairline, lineWidth: 0.5))
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
        .onChange(of: selection) { selectedRow = nil }
    }

    private var title: String { placeName.map { "Connections to \($0)" } ?? "Connections" }

    private var header: some View {
        HStack(spacing: Theme.Spacing.s) {
            Button { withAnimation(.smooth(duration: 0.25)) { isExpanded.toggle() } } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                        .frame(width: 12)
                    Text(title).font(.egSectionTitle)
                    if !isExpanded, !rows.isEmpty {
                        Text(Formatting.count(rows.count)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(isExpanded ? "Hide the connections panel" : "Show the connections panel")
            .accessibilityLabel(title)
            .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")
            .accessibilityHint(isExpanded ? "Hides the connections panel" : "Shows the connections panel")
            Spacer()
            Button("Show in Network Monitor") { if let row = target { onShowInMonitor(row) } }
                .buttonStyle(.link)
                .disabled(target == nil)
                .help("Open the selected connection (or the busiest one) in the Network Monitor")
        }
        .padding(.horizontal, Theme.Spacing.l).padding(.vertical, Theme.Spacing.s)
    }

    @ViewBuilder private var content: some View {
        Group {
            if selection.countryCode == nil {
                ContentUnavailableView("Nothing selected", systemImage: "hand.tap",
                                       description: Text("Click a country or pin on the map to see its connections."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if rows.isEmpty {
                ContentUnavailableView("No connections", systemImage: "network.slash",
                                       description: Text("No connections to \(placeName ?? "this place") match the current filters."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                table
            }
        }
        .frame(maxHeight: .infinity)
    }

    private var target: Connection? { rows.first { $0.id == selectedRow } ?? rows.first }

    private var table: some View {
        ListTable(rows, name: "mapConnections", label: title, columns: [
            OutlineColumn(id: "application", title: "Application", ideal: 160, min: 110, order: KeyPathComparator(\.app.name)) { CellContent(parts: [CellContent.icon($0.app, size: 18), .text($0.app.name)], help: $0.app.name) },
            OutlineColumn(id: "server", title: "Server", ideal: 240, min: 120, order: KeyPathComparator(\.endpoint.displayHost)) {
                CellContent(parts: [.text($0.endpoint.displayHost)], truncatesMiddle: true, help: $0.endpoint.displayHost)
            },
            OutlineColumn(id: "city", title: "City", ideal: 100, min: 64, isAvailable: hasCities, order: nil) { c in
                c.endpoint.geo.flatMap { $0.hasCity ? .text($0.city, color: .secondaryLabelColor) : nil } ?? .text("Unknown", color: .tertiaryLabelColor)
            },
            OutlineColumn(id: "connections", title: "Connections", ideal: 90, min: 76, isTrailing: true, order: KeyPathComparator(\.connectionCount)) { .number(Formatting.count($0.connectionCount)) },
            OutlineColumn(id: "data", title: "Data", ideal: 76, min: 56, isTrailing: true, order: nil) { .number(Formatting.bytes($0.bytesSent + $0.bytesReceived), color: .secondaryLabelColor) },
            OutlineColumn(id: "rule", title: "Rule", ideal: 44, order: nil) { c in
                CellContent(parts: [.symbol(c.verdict.action.symbolName, color: NSColor(c.verdict.action == .allow ? Theme.allowed : Theme.denied))], label: c.verdict.action == .allow ? "Allowed" : "Blocked")
            },
        ], fill: "server", selection: $selectedRow.asSet(), hasBackground: false, open: onShowInMonitor) { ids in
            if let c = rows.first(where: { ids.contains($0.id) }) {
                Button("Show in Network Monitor") { onShowInMonitor(c) }
                Divider()
                ViewScopeItems(app: c.app, country: c.endpoint.geo)
            }
        }
    }
}
