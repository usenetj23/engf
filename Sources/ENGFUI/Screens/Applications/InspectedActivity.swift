import SwiftUI
import ENGFCore

struct InspectedTrafficCard: View {
    let summary: ApplicationSummary

    static func lastActivity(_ seen: Date?, now: Date = Date()) -> String {
        guard let seen else { return "Never" }
        let relative = Formatting.relativeTime(from: seen, to: now)
        return relative == "now" ? relative : "\(relative) ago"
    }

    var body: some View {
        SectionCard("Traffic", symbol: "arrow.up.arrow.down") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                KeyValueRow("Sent") { Text(Formatting.bytes(summary.bytesSent)).foregroundStyle(Theme.outgoing) }
                KeyValueRow("Received") { Text(Formatting.bytes(summary.bytesReceived)).foregroundStyle(Theme.incoming) }
                KeyValueRow("Connections allowed", Formatting.count(summary.allowedCount))
                KeyValueRow("Connections denied", Formatting.count(summary.deniedCount))
                KeyValueRow("Last activity", Self.lastActivity(summary.lastSeen))
            }
        }
    }
}

struct InspectedConnectionsCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    private static let shown = 6

    var body: some View {
        let recent = model.connections.filter { $0.app.id == app.id }
        SectionCard("Recent Connections", symbol: "clock.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                if recent.isEmpty {
                    Text("No connections recorded.").font(.callout).foregroundStyle(.secondary)
                }
                ForEach(recent.prefix(Self.shown)) { connection in
                    Button { model.showInMonitor(connection) } label: { line(connection) }
                        .buttonStyle(.plain)
                        .help("Show in Network Monitor")
                }
                Button("Show All in Network Monitor", systemImage: "waveform.path.ecg") { model.navigate(to: .networkMonitor, search: app.name) }
                    .controlSize(.small)
                    .disabled(recent.isEmpty)
            }
        }
    }

    private func line(_ connection: Connection) -> some View {
        let endpoint = connection.endpoint
        return HStack(spacing: Theme.Spacing.s) {
            RuleBadge(connection.isDenied ? .denied : .allowed, size: 13)
            VStack(alignment: .leading, spacing: 0) {
                Text(endpoint.displayHost).font(.egMonoSmall).lineLimit(1).truncationMode(.middle)
                Text("\(endpoint.transport.title), port \(PortServices.display(connection.servicePort))")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            Text(Formatting.relativeTime(from: connection.lastSeen)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
        }
        .contentShape(Rectangle())
    }
}
