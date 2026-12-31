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
        ListTable(rows, name: "applications", label: tr("Applications"), columns: Self.columns(identities), fill: "application",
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
        Menu(tr("Add to Group")) {
            ForEach(model.appGroups) { group in
                Button(group.name) { model.addApplications(Array(chosen), toGroup: group.id) }
            }
        }
    }

    @ViewBuilder private func singleAppItems(_ app: AppIdentity) -> some View {
        Button(tr("Allow All Connections…"), systemImage: "checkmark.circle") { decision = AppDecisionRequest(app: app, action: .allow) }
        Button(tr("Deny All Connections…"), systemImage: "minus.circle") { decision = AppDecisionRequest(app: app, action: .deny) }
        Divider()
        Button(tr("New Rule for This App…"), systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
        Button(tr("Show Connections in Network Monitor"), systemImage: "waveform.path.ecg") { model.navigate(to: .networkMonitor, search: app.name) }
        RecordingMenu(app: app)
        Button(tr("Reveal in Finder"), systemImage: "folder") { FinderReveal.reveal(path: app.path) }
            .disabled(!FinderReveal.exists(app.path))
    }


    private static let allowedColor = NSColor(Theme.allowed)
    private static let deniedColor = NSColor(Theme.denied)

    private static func columns(_ identities: [String: AppIdentity]) -> [OutlineColumn<ApplicationRow>] {
        [nameColumn(identities), signingColumn()]
            + [countColumn("rules", tr("Rules"), ideal: 54, min: nil, \.ruleCount, color: .labelColor),
               countColumn("allowed", tr("Allowed"), ideal: 72, min: 52, \.allowed, color: allowedColor),
               countColumn("denied", tr("Denied"), ideal: 72, min: 52, \.denied, color: deniedColor),
               bytesColumn("sent", tr("Sent"), min: 60, \.sent),
               bytesColumn("received", tr("Received"), min: 64, \.received),
               activityColumn()]
    }

    private static func nameColumn(_ identities: [String: AppIdentity]) -> OutlineColumn<ApplicationRow> {
        OutlineColumn(id: "application", title: tr("Application"), ideal: 220, min: 150, help: tr("An application that used the network"),
                      order: KeyPathComparator(\.name)) { row in
            var parts: [CellContent.Part] = []
            if let app = identities[row.id] { parts.append(CellContent.icon(app, size: 20)) }
            parts.append(.text(row.name))
            if row.isLive { parts.append(.dot(allowedColor)) }
            return CellContent(parts: parts, help: row.name, label: row.isLive ? tr("\(row.name), active") : nil)
        }
    }

    private static func signingColumn() -> OutlineColumn<ApplicationRow> {
        OutlineColumn(id: "signing", title: tr("Signing"), ideal: 150, min: 100, order: KeyPathComparator(\.signingRank)) { row in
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
        OutlineColumn(id: "lastActivity", title: tr("Last Activity"), ideal: 100, min: 92, isTrailing: true, order: KeyPathComparator(\.lastActivity)) { row in
            .number(row.hasActivity ? Formatting.relativeTime(from: row.lastActivity) : tr("Never"), color: .secondaryLabelColor)
        }
    }
}
