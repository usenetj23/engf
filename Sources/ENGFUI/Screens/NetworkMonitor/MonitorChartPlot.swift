import SwiftUI
import ENGFCore

extension MonitorChart.Ink {
    var color: Color {
        switch self {
        case .received: Theme.incoming
        case .sent: Theme.outgoing
        case .slot(let i): Theme.chartSlots[i % Theme.chartSlots.count]
        case .rest: Color(nsColor: .systemGray)
        case .unsplit: Color(nsColor: .systemGray).opacity(0.45)
        }
    }
}

struct MonitorChartPlot: View {
    let chart: MonitorChart
    var data = MonitorChart.Data.total
    var hidden: Set<String> = []
    var showsAxes = false
    let onSelect: (Date, Date) -> Void
    var onOpen: (() -> Void)?
    @AppStorage(Self.softPeaksKey) private var softensPeaks = true
    static let softPeaksKey = "engf.monitor.chart.softPeaks"
    var startColumn: Int?

    var body: some View {
        MonitorChartMarks(chart: chart, data: data, hidden: hidden, showsAxes: showsAxes, softensPeaks: softensPeaks, ruler: MonitorChartRuler(
            chart: chart, data: data, hidden: hidden, onSelect: onSelect, onOpen: onOpen, column: startColumn))
            .equatable()
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Traffic over time")
            .accessibilityValue(summary)
    }

    private var summary: String {
        chart.series.filter { !hidden.contains($0.id) }.prefix(7)
            .map { "\($0.title): \(Formatting.bytes($0.bytes(data).reduce(0, &+)))" }.joined(separator: ", ")
    }
}

private struct MonitorChartMarks: View, @MainActor Equatable {
    let chart: MonitorChart
    let data: MonitorChart.Data
    let hidden: Set<String>
    let showsAxes: Bool
    let softensPeaks: Bool
    let ruler: MonitorChartRuler

    static func == (a: Self, b: Self) -> Bool { a.chart == b.chart && a.data == b.data && a.hidden == b.hidden && a.showsAxes == b.showsAxes && a.softensPeaks == b.softensPeaks }

    var body: some View {
        if showsAxes {
            MonitorChartWithAxes(chart: chart, data: data, hidden: hidden, softensPeaks: softensPeaks) { ruler }
        } else {
            let scale = MonitorChartScale(chart, data: data, hidden: hidden, softensPeaks: softensPeaks, isRound: false)
            MonitorChartShapes(layers: MonitorChartLayer.layers(chart, data: data, hidden: hidden, scale: scale)).overlay { ruler }
        }
    }
}

private struct MonitorChartRuler: View {
    let chart: MonitorChart
    let data: MonitorChart.Data
    let hidden: Set<String>
    let onSelect: (Date, Date) -> Void
    let onOpen: (() -> Void)?
    @State private var column: Int?
    @State private var drag: (from: CGFloat, to: CGFloat)?
    @State private var tooltip = CGSize.zero

    init(chart: MonitorChart, data: MonitorChart.Data, hidden: Set<String>, onSelect: @escaping (Date, Date) -> Void, onOpen: (() -> Void)?, column: Int?) {
        _column = State(initialValue: column)
        self.chart = chart; self.data = data; self.hidden = hidden; self.onSelect = onSelect; self.onOpen = onOpen
    }

    var body: some View {
        GeometryReader { geometry in
            let frame = geometry.frame(in: .local)
            if frame.width > 0 {
                ZStack(alignment: .topLeading) {
                    Rectangle().fill(.clear).contentShape(Rectangle())
                    if let drag {
                        Rectangle().fill(.tint.opacity(0.18))
                            .frame(width: abs(drag.to - drag.from), height: frame.height)
                            .offset(x: min(drag.from, drag.to), y: frame.minY)
                    } else if let column, chart.columns.seconds.indices.contains(column), let x = chart.share(of: chart.moment(column)).map({ frame.minX + $0 * frame.width }) {
                        Rectangle().fill(.secondary).frame(width: 1, height: frame.height).offset(x: x, y: frame.minY)
                        MonitorChartTooltip(chart: chart, data: data, hidden: hidden, column: column)
                            .onGeometryChange(for: CGSize.self) { $0.size } action: { tooltip = $0 }
                            .offset(x: x + 10 + tooltip.width > geometry.size.width ? max(0, x - 10 - tooltip.width) : x + 10, y: frame.minY)
                    }
                }
                .onContinuousHover { phase in
                    let next: Int? = if case .active(let point) = phase { self.column(at: (point.x - frame.minX) / frame.width) } else { nil }
                    if next != column { column = next }
                }
                .gesture(DragGesture(minimumDistance: 4)
                    .onChanged { drag = ($0.startLocation.x, $0.location.x) }
                    .onEnded { value in
                        drag = nil
                        let ends = [value.startLocation.x, value.location.x].map { min(max(($0 - frame.minX) / frame.width, 0), 1) }
                        if let from = chart.date(at: ends.min() ?? 0), let to = chart.date(at: ends.max() ?? 0) { onSelect(from, to) }
                    })
                .onTapGesture { onOpen?() }
            }
        }
    }

    private func column(at share: Double) -> Int? {
        guard let date = chart.date(at: share), let found = chart.column(at: date), chart.columns.seconds[found] > 0 else { return nil }
        return found
    }
}

struct MonitorChartTooltip: View {
    let chart: MonitorChart
    let data: MonitorChart.Data
    let hidden: Set<String>
    let column: Int

    var body: some View {
        let seconds = chart.columns.seconds[column]
        let rows = chart.series.filter { !hidden.contains($0.id) }.map { (series: $0, bytes: $0.bytes(data)[column]) }
            .filter { $0.series.ink != .unsplit || $0.bytes > 0 }
        let total = rows.reduce(UInt64(0)) { $0 &+ $1.bytes }
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(period).font(.caption.weight(.semibold))
            Grid(alignment: .leading, horizontalSpacing: Theme.Spacing.s, verticalSpacing: Theme.Spacing.xxs) {
                ForEach(rows, id: \.series.id) { row in line(row.series.title, row.bytes, seconds, color: row.series.ink.color) }
                if rows.count > 1 { line("Total", total, seconds, color: nil) }
            }
        }
        .font(.caption)
        .fixedSize()
        .chartTooltip()
    }

    private func line(_ title: String, _ bytes: UInt64, _ seconds: Double, color: Color?) -> some View {
        GridRow {
            Capsule().fill(color ?? .clear).frame(width: 10, height: 3)
            Text(title).foregroundStyle(.secondary).lineLimit(1).frame(maxWidth: 160, alignment: .leading)
            Text(Formatting.rate(Double(bytes) / seconds)).fontWeight(.semibold).monospacedDigit().fixedSize().gridColumnAlignment(.trailing)
            Text(Formatting.bytes(bytes)).foregroundStyle(.secondary).monospacedDigit().fixedSize().gridColumnAlignment(.trailing)
        }
    }

    private var period: String {
        let start = chart.columns.edges[column], end = chart.columns.edges[column + 1]
        if chart.columns.resolution == .day {
            let last = end.addingTimeInterval(-1)
            let first = start.formatted(date: .abbreviated, time: .omitted)
            return Calendar.current.isDate(start, inSameDayAs: last) ? first : "\(first) to \(last.formatted(date: .abbreviated, time: .omitted))"
        }
        let time: Date.FormatStyle.TimeStyle = chart.columns.resolution == .tenSeconds ? .standard : .shortened
        let day = Calendar.current.isDateInToday(start) ? "" : "\(start.formatted(date: .abbreviated, time: .omitted)), "
        return "\(day)\(start.formatted(date: .omitted, time: time)) to \(end.formatted(date: .omitted, time: time))"
    }
}

struct MonitorChartKey: View {
    let chart: MonitorChart

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            ForEach(chart.series) { series in
                HStack(spacing: Theme.Spacing.xs) {
                    Circle().fill(series.ink.color).frame(width: 8, height: 8)
                    Text(series.title).lineLimit(1).truncationMode(.middle)
                }
            }
            Spacer(minLength: 0)
        }
        .font(.caption).foregroundStyle(.secondary)
        .accessibilityHidden(true)
    }
}
