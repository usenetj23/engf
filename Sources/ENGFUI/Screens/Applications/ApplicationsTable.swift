import SwiftUI
import AppKit
import ENGFCore

struct ApplicationsTable: View {
    @Environment(AppModel.self) private var model
    let rows: [ApplicationRow]
    let identities: [String: AppIdentity]
    @Binding var selection: Set<String>
    @Binding var decision: AppDecisionRequest?
    let open: () -> Void

    var body: some View {
        ListTable(rows, name: "applications", label: "Applications", columns: Self.columns(identities), fill: "application",
                  sortedBy: KeyPathComparator(\.lastActivity, order: .reverse), selection: $selection, allowsMultipleSelection: true,
                  drag: { AppDrag.payload($0.id) }, open: { _ in open() }) { chosen in
            menu(for: chosen)
        }
    }


    @ViewBuilder private func menu(for chosen: Set<String>) -> some View {
        if !chosen.isEmpty, !model.appGroups.isEmpty { groupMenu(chosen) }
        if chosen.count == 1, let app = chosen.first.flatMap({ identities[$0] }) { singleAppItems(app) }
    }

    private func groupMenu(_ chosen: Set<String>) -> some View {
        Menu("Add to Group") {
            ForEach(model.appGroups) { group in
                Button(group.name) { model.addApplications(Array(chosen), toGroup: group.id) }
            }
        }
    }

    @ViewBuilder private func singleAppItems(_ app: AppIdentity) -> some View {
        Button("Allow All Connections…", systemImage: "checkmark.circle") { decision = AppDecisionRequest(app: app, action: .allow) }
        Button("Deny All Connections…", systemImage: "minus.circle") { decision = AppDecisionRequest(app: app, action: .deny) }
        Divider()
        Button("New Rule for This App…", systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
        Button("Show Connections in Network Monitor", systemImage: "waveform.path.ecg") { model.navigate(to: .networkMonitor, search: app.name) }
        RecordingMenu(app: app)
        Button("Reveal in Finder", systemImage: "folder") { FinderReveal.reveal(path: app.path) }
            .disabled(!FinderReveal.exists(app.path))
    }


    private static let allowedColor = NSColor(Theme.allowed)
    private static let deniedColor = NSColor(Theme.denied)

    private static func columns(_ identities: [String: AppIdentity]) -> [OutlineColumn<ApplicationRow>] {
        [nameColumn(identities), signingColumn()]
            + [countColumn("rules", "Rules", ideal: 54, min: nil, \.ruleCount, color: .labelColor),
               countColumn("allowed", "Allowed", ideal: 72, min: 52, \.allowed, color: allowedColor),
               countColumn("denied", "Denied", ideal: 72, min: 52, \.denied, color: deniedColor),
               bytesColumn("sent", "Sent", min: 60, \.sent),
               bytesColumn("received", "Received", min: 64, \.received),
               activityColumn()]
    }

    private static func nameColumn(_ identities: [String: AppIdentity]) -> OutlineColumn<ApplicationRow> {
        OutlineColumn(id: "application", title: "Application", ideal: 220, min: 150, help: "An application that used the network",
                      order: KeyPathComparator(\.name)) { row in
            var parts: [CellContent.Part] = []
            if let app = identities[row.id] { parts.append(CellContent.icon(app, size: 20)) }
            parts.append(.text(row.name))
            if row.isLive { parts.append(.dot(allowedColor)) }
            return CellContent(parts: parts, help: row.name, label: row.isLive ? "\(row.name), active" : nil)
        }
    }

    private static func signingColumn() -> OutlineColumn<ApplicationRow> {
        OutlineColumn(id: "signing", title: "Signing", ideal: 150, min: 100, order: KeyPathComparator(\.signingRank)) { row in
            let style = SigningStyle(row.signing)
            let summary = row.signing.summary
            return CellContent(parts: [.symbol(style.symbol, color: NSColor(style.color)), .text(style.label)], help: summary, label: summary)
        }
    }

    private static func countColumn(_ id: String, _ title: String, ideal: CGFloat, min: CGFloat?, _ value: KeyPath<ApplicationRow, Int> & Sendable,
                                    color: NSColor) -> OutlineColumn<ApplicationRow> {
        var column = OutlineColumn(id: id, title: title, ideal: ideal, isTrailing: true, order: KeyPathComparator(value)) { row in
            let count = row[keyPath: value]
            return CellContent.number(Formatting.count(count), color: count == 0 ? .secondaryLabelColor : color)
        }
        if let min { column.min = min }
        return column
    }

    private static func bytesColumn(_ id: String, _ title: String, min: CGFloat, _ value: KeyPath<ApplicationRow, UInt64> & Sendable)
        -> OutlineColumn<ApplicationRow> {
        OutlineColumn(id: id, title: title, ideal: 84, min: min, isTrailing: true, order: KeyPathComparator(value)) { row in
            .number(Formatting.bytes(row[keyPath: value]), color: .secondaryLabelColor)
        }
    }

    private static func activityColumn() -> OutlineColumn<ApplicationRow> {
        OutlineColumn(id: "lastActivity", title: "Last Activity", ideal: 100, min: 92, isTrailing: true, order: KeyPathComparator(\.lastActivity)) { row in
            .number(row.hasActivity ? Formatting.relativeTime(from: row.lastActivity) : "Never", color: .secondaryLabelColor)
        }
    }
}
