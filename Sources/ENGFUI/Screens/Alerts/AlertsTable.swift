import SwiftUI
import AppKit
import ENGFCore

nonisolated struct AlertRow: Identifiable, Sendable {
    let alert: SecurityAlert
    let state: String
    var id: String { alert.id }
    var severity: AlertSeverity { alert.severity }
    var kind: String { alert.kind.title }
    var applications: String { alert.appNames.joined(separator: ", ") }
    var occurredAt: Date { alert.occurredAt }
}

struct AlertsTable: View {
    @Environment(AppModel.self) private var model
    let alerts: [SecurityAlert]
    let now: Date
    @Binding var selection: String?
    let showInspector: () -> Void
    @State private var sortOrder: [KeyPathComparator<AlertRow>] = []
    @AppStorage("engf.alerts.columnLayout") private var storedColumns = Data()

    private static let block = "block"
    private static let denied = NSColor(Theme.denied)

    private var rows: [AlertRow] {
        let rows = alerts.map { AlertRow(alert: $0, state: model.reviewLabel(of: $0)) }
        return sortOrder.isEmpty ? rows : rows.sorted(using: sortOrder)
    }

    var body: some View {
        OutlineTable(rows: rows, children: { _ in [] }, opens: { _ in false }, columns: columns, expanded: [], setExpanded: { _, _ in },
                     selection: $selection.asSet(), sortOrder: $sortOrder,
                     layout: $storedColumns.columnLayout(),
                     accessibilityLabel: tr("Findings"),
                     menu: { row in row.map { NSHostingMenu(rootView: AlertRowMenu(alert: $0.alert).environment(model)) } },
                     open: { _ in showInspector() },
                     perform: { _, row in model.blockSecurityAlert(row.alert) })
    }

    private var columns: [OutlineColumn<AlertRow>] {
        [
            OutlineColumn(id: "finding", title: tr("Finding"), ideal: 460, min: 200, isFixed: true, order: KeyPathComparator(\.severity)) { row in
                CellContent(parts: [.symbol(row.severity.symbol, color: NSColor(row.severity.color)), .text(shown(row.alert.message))],
                            help: shown(row.alert.message), label: "\(row.severity.title), \(shown(row.alert.message))")
            },
            OutlineColumn(id: "kind", title: tr("Type"), ideal: 150, min: 80, order: KeyPathComparator(\.kind)) { .text($0.kind, color: .secondaryLabelColor) },
            OutlineColumn(id: "application", title: tr("Application"), ideal: 130, min: 80, order: KeyPathComparator(\.applications)) { row in
                .text(row.applications, color: .secondaryLabelColor, help: row.applications.isEmpty ? nil : row.applications)
            },
            OutlineColumn(id: "state", title: tr("State"), ideal: 90, min: 60, order: KeyPathComparator(\.state)) { .text($0.state, color: .secondaryLabelColor) },
            OutlineColumn(id: "block", title: tr("Block"), ideal: 50, min: 44, max: 70, order: nil, content: blockCell),
            OutlineColumn(id: "last", title: tr("Last"), ideal: 70, min: 56, isTrailing: true, order: KeyPathComparator(\.occurredAt)) { row in
                .text(Formatting.relativeTime(from: row.occurredAt, to: now), color: .secondaryLabelColor, isTrailing: true)
            }
        ]
    }

    private func blockCell(_ row: AlertRow) -> CellContent {
        guard row.alert.kind.entityIsHost, let host = row.alert.blockableHost else { return CellContent() }
        if model.alertBlock(row.alert)?.lifetime == .forever {
            return CellContent(parts: [.symbol("minus.circle.fill", color: Self.denied)], help: tr("Blocked##state"), label: tr("Blocked##state"))
        }
        return CellContent(parts: [.button(symbol: "minus.circle", color: Self.denied, .init(id: Self.block, label: tr("Block \(host)")))],
                           help: tr("Deny this destination for every program, with no end date"), label: tr("Not blocked"))
    }
}

private struct AlertRowMenu: View {
    @Environment(AppModel.self) private var model
    let alert: SecurityAlert

    var body: some View {
        ReviewStateMenu { model.setReviewState($0, for: [alert]) }
        if alert.kind != .changedWhileClosed {
            Button(tr("Show in Network Monitor"), systemImage: "waveform.path.ecg") { model.showSecurityAlertInMonitor(alert) }
        }
        if alert.kind.entityIsHost, let host = alert.blockableHost {
            Divider()
            Button(tr("Block for 24 Hours"), systemImage: "clock.badge.xmark") { model.blockSecurityAlertTemporarily(alert) }
                .disabled(model.alertBlock(alert) != nil)
            Button(IPAddress(host) == nil ? tr("Block Host") : tr("Block IP"), systemImage: "minus.circle") { model.blockSecurityAlert(alert) }
                .disabled(model.alertBlock(alert)?.lifetime == .forever)
        }
        Divider()
        AlertIgnoreItems(alert: alert)
    }
}
