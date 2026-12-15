import SwiftUI
import ENGFCore

struct MapConnectionsCard: View {
    let placeName: String?
    let rows: [Connection]
    let selection: MapSelection
    let onShowInMonitor: (Connection) -> Void
    @Binding var isExpanded: Bool

    @State private var selectedRow: Connection.ID?
    @State private var columns = TableColumnCustomization<Connection>()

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
        .onAppear { updateCityColumn() }
        .onChange(of: hasCities) { updateCityColumn() }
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

    private func updateCityColumn() { columns[visibility: "city"] = hasCities ? .automatic : .hidden }

    private var table: some View {
        Table(rows, selection: $selectedRow, columnCustomization: $columns) {
            TableColumn("Application") { c in
                HStack(spacing: 7) {
                    AppIconTile(app: c.app, size: 18)
                    Text(c.app.name).fontWeight(.medium).lineLimit(1)
                }
            }
            .width(min: 110, ideal: 160)
            .customizationID("application")
            TableColumn("Server") { c in
                Text(c.endpoint.displayHost).font(.egMonoSmall).lineLimit(1).truncationMode(.middle)
            }
            .width(min: 120, ideal: 240)
            .customizationID("server")
            TableColumn("City") { c in
                if let geo = c.endpoint.geo, geo.hasCity { Text(geo.city).foregroundStyle(.secondary).lineLimit(1) }
                else { Text("Unknown").foregroundStyle(.tertiary) }
            }
            .width(min: 64, ideal: 100)
            .customizationID("city")
            TableColumn("Connections") { c in
                Text(Formatting.count(c.connectionCount)).tabularNumbers()
            }
            .width(min: 76, ideal: 90)
            .alignment(.trailing)
            .customizationID("connections")
            TableColumn("Data") { c in
                Text(Formatting.bytes(c.bytesSent + c.bytesReceived)).tabularNumbers().foregroundStyle(.secondary)
            }
            .width(min: 56, ideal: 76)
            .alignment(.trailing)
            .customizationID("data")
            TableColumn("Rule") { c in RuleBadge(action: c.verdict.action) }
                .width(44)
                .customizationID("rule")
        }
        .contextMenu(forSelectionType: Connection.ID.self) { ids in
            if let c = rows.first(where: { ids.contains($0.id) }) {
                Button("Show in Network Monitor") { onShowInMonitor(c) }
                Divider()
                ViewScopeItems(app: c.app, country: c.endpoint.geo)
            }
        } primaryAction: { ids in
            if let c = rows.first(where: { ids.contains($0.id) }) { onShowInMonitor(c) }
        }
        .tableStyle(.inset)
        .scrollContentBackground(.hidden)
    }
}
