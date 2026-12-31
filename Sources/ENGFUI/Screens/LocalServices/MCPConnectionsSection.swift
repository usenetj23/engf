import SwiftUI
import ENGFCore

struct MCPConnectionsSection: View {
    @Environment(AppModel.self) private var model
    let server: MCPServer

    struct Row: Identifiable {
        let host: String
        var count = 0
        var bytes: UInt64 = 0
        var lastSeen = Date.distantPast
        var denied = false
        var id: String { host }
    }

    static func rows(_ connections: some Collection<Connection>, server: MCPServer, resolved: String?) -> [Row] {
        var byHost: [String: Row] = [:]
        for c in connections where c.direction == .outgoing && MCPWatch.isProcess(of: server, app: c.app, resolved: resolved) {
            var row = byHost[c.endpoint.displayHost] ?? Row(host: c.endpoint.displayHost)
            row.count += c.connectionCount
            row.bytes += c.bytesSent + c.bytesReceived
            row.lastSeen = max(row.lastSeen, c.lastSeen)
            if c.wasRefused { row.denied = true }
            byHost[row.host] = row
        }
        return byHost.values.sorted { ($0.lastSeen, $0.host) > ($1.lastSeen, $1.host) }
    }

    var body: some View {
        let rows = Self.rows(model.connections, server: server, resolved: MCPWatch.resolve(command: server.command))
        Section(tr("Connections")) {
            if rows.isEmpty { Text(tr("None recorded.")).foregroundStyle(.secondary) }
            ForEach(rows.prefix(20)) { row in
                LabeledContent {
                    Text("\(Formatting.count(row.count)), \(Formatting.bytes(row.bytes))").monospacedDigit().foregroundStyle(row.denied ? Theme.attention : Color.secondary)
                } label: {
                    Text(row.host).textSelection(.enabled)
                }
                .help(row.denied ? tr("Last seen \(row.lastSeen.formatted(date: .abbreviated, time: .shortened)), denied")
                      : tr("Last seen \(row.lastSeen.formatted(date: .abbreviated, time: .shortened))"))
            }
        }
    }
}
