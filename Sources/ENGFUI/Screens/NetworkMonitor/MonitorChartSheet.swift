import SwiftUI
import ENGFCore

struct MonitorChartSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let vm: MonitorViewModel
    let onSelect: (Date, Date) -> Void
    @State private var data = MonitorChart.Data.total
    @State private var hidden: Set<String> = []
    @AppStorage(MonitorChartPlot.softPeaksKey) private var softensPeaks = true
    @AppStorage(MonitorChartShapes.opacityKey) private var opacity = Theme.areaOpacity

    var body: some View {
        let chart = vm.chart
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.m) {
                VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                    Text(title(chart)).font(.title2.weight(.semibold))
                    Text(model.monitorSpan.map(TimeSpan.text) ?? model.monitorRange.title).foregroundStyle(.secondary)
                }
                Spacer()
                HStack(spacing: Theme.Spacing.s) {
                    Text(tr("Opacity"))
                    Slider(value: $opacity, in: 0...1).frame(width: 110)
                        .accessibilityLabel(tr("Opacity"))
                        .accessibilityValue(opacity.formatted(.percent.precision(.fractionLength(0))))
                    Text(opacity.formatted(.percent.precision(.fractionLength(0)))).foregroundStyle(.secondary).monospacedDigit()
                        .frame(width: 38, alignment: .trailing)
                }
                Toggle(tr("Soften Peaks"), isOn: $softensPeaks).toggleStyle(.checkbox)
                if chart.isSplit {
                    Picker(tr("Data"), selection: $data) { ForEach(MonitorChart.Data.allCases) { Text($0.title).tag($0) } }
                        .pickerStyle(.segmented).labelsHidden().fixedSize()
                        .accessibilityLabel(tr("Data"))
                }
            }
            HStack(spacing: Theme.Spacing.l) { MonitorPeriodControls() }
            if chart.isEmpty {
                ContentUnavailableView(tr("No Traffic"), systemImage: "chart.xyaxis.line", description: Text(tr("No traffic recorded in this range")))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                MonitorChartPlot(chart: chart, data: shownData(chart), hidden: hidden, showsAxes: true, onSelect: onSelect)
                    .frame(maxWidth: .infinity, minHeight: 260, maxHeight: .infinity)
                    .zIndex(1)
                MonitorChartLegend(rows: MonitorChartLegend.rows(chart, data: shownData(chart)), hidden: $hidden)
                    .frame(height: MonitorChartLegend.height(rows: chart.series.count))
            }
            HStack {
                Spacer()
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(Theme.Spacing.xl)
        .frame(minWidth: 760, idealWidth: 1_000, minHeight: 620, idealHeight: 720)
        .presentationSizing(.fitted)
        .onExitCommand { dismiss() }
        .onClickOutsideSheet { dismiss() }
        .onChange(of: chart.grouping) { hidden = [] }
    }

    private func shownData(_ chart: MonitorChart) -> MonitorChart.Data { chart.isSplit ? data : .total }

    private func title(_ chart: MonitorChart) -> String {
        switch chart.grouping {
        case .apps: tr("Traffic by Application")
        case .domains: tr("Traffic by Domain")
        case .countries: tr("Traffic by Country")
        case .direction: tr("Traffic by Direction")
        case .network: tr("Internet and Local Network Traffic")
        case .helper: tr("Traffic by Helper")
        case .flat: tr("Received and Sent")
        }
    }
}

struct MonitorChartLegend: View {
    struct Row: Identifiable, Equatable {
        var id: String
        var title: String
        var ink: MonitorChart.Ink
        var stats: SeriesStats
    }

    let rows: [Row]
    @Binding var hidden: Set<String>

    private static let numberWidth: CGFloat = 80
    private static let rowHeight: CGFloat = 24
    private static let headerHeight: CGFloat = 42
    private static let shownRows = 3...8

    static func height(rows: Int) -> CGFloat {
        headerHeight + rowHeight * CGFloat(min(max(rows, shownRows.lowerBound), shownRows.upperBound))
    }

    static func rows(_ chart: MonitorChart, data: MonitorChart.Data) -> [Row] {
        chart.series.map { Row(id: $0.id, title: $0.title, ink: $0.ink, stats: SeriesStats(bytes: $0.bytes(data), seconds: chart.columns.seconds)) }
    }

    var body: some View {
        ListTable(rows, name: "chartLegend", label: tr("Series"), columns: [
            OutlineColumn(id: "series", title: tr("Series"), ideal: 190, min: 160, order: nil) { row in
                CellContent(parts: [.checkbox(isOn: !hidden.contains(row.id), .init(id: "shown", label: tr("Show \(row.title)"))), .tile("", color: NSColor(row.ink.color), size: 10), .text(row.title)],
                            help: row.title, label: hidden.contains(row.id) ? tr("\(row.title), hidden") : tr("\(row.title), shown"))
            },
            speed("min", tr("Min"), \.min), speed("max", tr("Max"), \.max), speed("last", tr("Last##speed"), \.last), speed("mean", tr("Mean"), \.mean),
            OutlineColumn(id: "sum", title: tr("Sum"), ideal: Self.numberWidth, order: nil) { .text(Formatting.bytes($0.stats.sum)) },
        ], fill: "series") { _, row in
            if !hidden.insert(row.id).inserted { hidden.remove(row.id) }
        }
    }

    private func speed(_ id: String, _ title: String, _ value: KeyPath<SeriesStats, Double>) -> OutlineColumn<Row> {
        OutlineColumn(id: id, title: title, ideal: Self.numberWidth, help: "", order: nil) { .text(Formatting.rate($0.stats[keyPath: value])) }
    }
}
