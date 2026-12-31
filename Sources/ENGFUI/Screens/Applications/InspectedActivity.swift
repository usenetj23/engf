import SwiftUI
import ENGFCore

struct InspectedTrafficCard: View {
    let summary: ApplicationSummary

    static func lastActivity(_ seen: Date?, now: Date = Date()) -> String {
        guard let seen else { return tr("Never") }
        let relative = Formatting.relativeTime(from: seen, to: now, nowLabel: "")
        return relative.isEmpty ? tr("now") : tr("\(relative) ago")
    }

    var body: some View {
        SectionCard(tr("Traffic"), symbol: "arrow.up.arrow.down") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                KeyValueRow(tr("Sent")) { Text(Formatting.bytes(summary.bytesSent)).foregroundStyle(Theme.outgoing) }
                KeyValueRow(tr("Received")) { Text(Formatting.bytes(summary.bytesReceived)).foregroundStyle(Theme.incoming) }
                KeyValueRow(tr("Connections allowed"), Formatting.count(summary.allowedCount))
                KeyValueRow(tr("Connections denied"), Formatting.count(summary.deniedCount))
                KeyValueRow(tr("Last activity"), Self.lastActivity(summary.lastSeen))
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
        SectionCard(tr("Recent Connections"), symbol: "clock.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                if recent.isEmpty {
                    Text(tr("No connections recorded.")).font(.callout).foregroundStyle(.secondary)
                }
                ForEach(recent.prefix(Self.shown)) { connection in
                    Button { model.showInMonitor(connection) } label: { line(connection) }
                        .buttonStyle(.plain)
                        .help(tr("Show in Network Monitor"))
                }
                Button(tr("Show All in Network Monitor"), systemImage: "waveform.path.ecg") { model.navigate(to: .networkMonitor, search: app.name) }
                    .controlSize(.small)
                    .disabled(recent.isEmpty)
            }
        }
    }

    static func refused(_ connection: Connection) -> String {
        let text = tr("\(connection.attemptsRefused) denied")
        return connection.isRefusedAtLeast ? tr("At least \(text)") : text
    }

    private func line(_ connection: Connection) -> some View {
        let endpoint = connection.endpoint
        return HStack(spacing: Theme.Spacing.s) {
            RuleBadge(connection.isDenied ? .denied : .allowed, size: 13)
                .accessibilityLabel(connection.isDenied ? tr("Denied now") : tr("Allowed now"))
                .help(connection.isDenied ? tr("Denied now") : tr("Allowed now"))
            VStack(alignment: .leading, spacing: 0) {
                Text(endpoint.displayHost).font(.egMonoSmall).lineLimit(1).truncationMode(.middle)
                Text(tr("\(endpoint.transport.title), port \(PortServices.display(connection.servicePort))"))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            if connection.attemptsRefused > 0 {
                Text(Self.refused(connection)).font(.caption).foregroundStyle(Theme.denied).tabularNumbers().lineLimit(1).fixedSize()
            }
            Text(Formatting.relativeTime(from: connection.lastSeen)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
        }
        .contentShape(Rectangle())
    }
}
