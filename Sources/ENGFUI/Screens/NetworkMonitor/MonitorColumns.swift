import SwiftUI
import ENGFCore

extension MonitorTable {
    typealias Columns = TableColumnContent<MonitorRow, KeyPathComparator<MonitorRow>>

    @TableColumnBuilder<MonitorRow, KeyPathComparator<MonitorRow>>
    var rateColumns: some Columns {
        TableColumn("Network Rate", value: \.totalRate) { MonitorRateCell(rate: $0.rate) }
            .width(min: 90, ideal: 160).alignment(.numeric).customizationID("rate")
        TableColumn("History", value: \.historyTotal) { row in
            if model.settings.monitorActivityStyle == .meter { MonitorMeterCell(rate: row.rate) } else { MonitorHistoryCell(history: row.history) }
        }
            .width(min: 40, ideal: 44, max: 60).customizationID(MonitorTable.historyColumnID).defaultVisibility(.hidden)
    }

    var ruleIDColumn: some Columns {
        TableColumn("Rule ID", value: \.ruleIDText) { row in
            MonitorRuleIDCell(row: row).environment(model)
        }
        .width(min: 66, ideal: 76).customizationID("ruleID")
    }

    @TableColumnBuilder<MonitorRow, KeyPathComparator<MonitorRow>>
    var hiddenColumns: some Columns {
        connectionColumns
        detailColumns
    }

    @TableColumnBuilder<MonitorRow, KeyPathComparator<MonitorRow>>
    var connectionColumns: some Columns {
        textColumn("Application", \.application, id: "application", ideal: 140)
        textColumn("Address", \.address, id: "address", ideal: 130)
        textColumn("Protocol", \.protocolName, id: "protocol", ideal: 60)
        textColumn("Application Protocol", \.applicationProtocol, id: "applicationProtocol", ideal: 110)
        textColumn("Direction", \.directionName, id: "direction", ideal: 74)
        TableColumn("Local Port", value: \.localPort) { Text($0.localPort == 0 ? "" : String($0.localPort)).tabularNumbers() }
            .width(min: 56, ideal: 70).customizationID("localPort").defaultVisibility(.hidden)
        textColumn("Interface", \.interfaceName, id: "interface", ideal: 100)
        TableColumn("State", value: \.stateName) { row in
            Text(row.stateName).foregroundStyle(row.stateColor).lineLimit(1)
        }
        .width(min: 44, ideal: 90).customizationID("state").defaultVisibility(.hidden)
        TableColumn("Connections", value: \.connections) { Text(Formatting.count($0.connections)).tabularNumbers() }
            .width(min: 56, ideal: 80).alignment(.numeric).customizationID("connections").defaultVisibility(.hidden)
        TableColumn("Total", value: \.total) { Text(Formatting.bytes($0.total)).tabularNumbers() }
            .width(min: 56, ideal: 78).alignment(.numeric).customizationID("total").defaultVisibility(.hidden)
    }

    @TableColumnBuilder<MonitorRow, KeyPathComparator<MonitorRow>>
    var detailColumns: some Columns {
        TableColumn("First Seen", value: \.firstSeen) { row in
            Text(row.firstSeen, format: .dateTime.day().month().hour().minute()).tabularNumbers()
        }
        .width(min: 80, ideal: 110).customizationID("firstSeen").defaultVisibility(.hidden)
        textColumn("Decided By", \.decidedBy, id: "decidedBy", ideal: 180)
        textColumn("Network Owner", \.owner, id: "owner", ideal: 160)
        TableColumn("Reputation", value: \.reputationRank) { Text($0.reputationText) }
            .width(min: 60, ideal: 80).customizationID("reputation").defaultVisibility(.hidden)
        TableColumn("PID", value: \.pid) { Text($0.pid == 0 ? "" : String($0.pid)).tabularNumbers() }
            .width(min: 44, ideal: 60).customizationID("pid").defaultVisibility(.hidden)
        textColumn("User", \.userName, id: "user", ideal: 90)
        textColumn("Bundle ID", \.bundleID, id: "bundleID", ideal: 180)
        textColumn("Signature", \.signature, id: "signature", ideal: 200)
        textColumn("Path", \.path, id: "path", ideal: 260)
    }

    private func textColumn(_ title: String, _ value: KeyPath<MonitorRow, String> & Sendable, id: String, ideal: CGFloat) -> some Columns {
        TableColumn(title, value: value) { row in
            Text(row[keyPath: value]).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(row[keyPath: value])
        }
        .width(min: 44, ideal: ideal)
        .customizationID(id)
        .defaultVisibility(.hidden)
    }
}

private struct MonitorRateCell: View {
    let rate: RuleRate

    var body: some View {
        if rate.down > 0 || rate.up > 0 {
            HStack(spacing: Theme.Spacing.s) {
                part(rate.down, "arrow.down", Theme.incoming)
                part(rate.up, "arrow.up", Theme.outgoing)
            }
            .lineLimit(1)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Download \(Formatting.rate(rate.down)), upload \(Formatting.rate(rate.up))")
        }
    }

    private func part(_ value: Double, _ symbol: String, _ color: Color) -> some View {
        HStack(spacing: 2) {
            Image(systemName: symbol).foregroundStyle(color)
            Text(Formatting.rate(value)).tabularNumbers()
        }
    }
}

private struct MonitorHistoryCell: View {
    let history: [RuleRate]

    private static let barWidth: CGFloat = 2
    private static let barGap: CGFloat = 1
    private static let trackHeight: CGFloat = 8
    private static let rowGap: CGFloat = 2

    var body: some View {
        if history.contains(where: { $0.up > 0 || $0.down > 0 }) {
            let width = CGFloat(FlowHistory.slotCount) * (Self.barWidth + Self.barGap) - Self.barGap
            Canvas { context, _ in
                draw(history.map(\.up), color: Theme.outgoing, top: 0, in: &context)
                draw(history.map(\.down), color: Theme.incoming, top: Self.trackHeight + Self.rowGap, in: &context)
            }
            .frame(width: width, height: Self.trackHeight * 2 + Self.rowGap)
            .help(summary)
            .accessibilityElement()
            .accessibilityLabel(summary)
        }
    }

    private var summary: String {
        let moved = FlowHistory.bytes(history)
        return "Last minute: received \(Formatting.bytes(UInt64(moved.down))), sent \(Formatting.bytes(UInt64(moved.up)))"
    }

    private func draw(_ values: [Double], color: Color, top: CGFloat, in context: inout GraphicsContext) {
        let peak = max(1, values.max() ?? 0)
        let bottom = top + Self.trackHeight
        for (slot, value) in values.enumerated() {
            let left = CGFloat(slot) * (Self.barWidth + Self.barGap)
            context.fill(Path(CGRect(x: left, y: top, width: Self.barWidth, height: Self.trackHeight)), with: .color(Color(nsColor: .quaternaryLabelColor)))
            guard value > 0 else { continue }
            let height = max(1, Self.trackHeight * CGFloat(value / peak))
            context.fill(Path(CGRect(x: left, y: bottom - height, width: Self.barWidth, height: height)), with: .color(color))
        }
    }
}

private struct MonitorMeterCell: View {
    let rate: RuleRate

    var body: some View {
        if rate.up > 0 || rate.down > 0 {
            VStack(alignment: .leading, spacing: 2) {
                row(rate.up, Theme.outgoing)
                row(rate.down, Theme.incoming)
            }
            .help(summary)
            .accessibilityElement()
            .accessibilityLabel(summary)
        }
    }

    private var summary: String { "Download \(Formatting.rate(rate.down)), upload \(Formatting.rate(rate.up))" }

    private func row(_ value: Double, _ color: Color) -> some View {
        let lit = MenuBarItemImage.meterLevel(value)
        return HStack(spacing: 1) {
            ForEach(0..<MenuBarItemImage.barCount, id: \.self) { slot in
                Rectangle().fill(slot < lit ? color : Color(nsColor: .quaternaryLabelColor)).frame(width: 2, height: 8)
            }
        }
    }
}

private struct MonitorRuleIDCell: View {
    @Environment(AppModel.self) private var model
    let row: MonitorRow

    var body: some View {
        if let id = row.ruleID {
            if let rule = model.rule(id: id) {
                Button(row.ruleIDText) { model.showRule(id) }
                    .buttonStyle(.link)
                    .monospaced()
                    .help(model.ruleSentence(rule))
                    .accessibilityLabel("Show rule \(row.ruleIDText)")
            } else {
                Text(row.ruleIDText).monospaced().foregroundStyle(.secondary).help("This rule no longer exists")
            }
        }
    }
}

private extension MonitorRow {
    var stateColor: Color {
        switch connection?.state {
        case .established: .green
        case .blocked: .red
        case .datagram: .primary
        case .closed: .secondary
        case nil: listening == nil ? .secondary : .blue
        }
    }
}
