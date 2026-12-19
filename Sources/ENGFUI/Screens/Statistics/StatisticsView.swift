import SwiftUI
import ENGFCore

extension AppModel {
    public static let statisticsWindowID = "statistics"
}

public struct StatisticsView: View {
    @Environment(AppModel.self) private var model
    @State private var period = StatisticsPeriod.today
    @State private var statistics = TrafficStatistics.empty(.today)
    @State private var mode = Mode.overview
    @State private var comparisonPeriod = ComparisonPeriod.week

    private enum Mode: String, CaseIterable, Identifiable {
        case overview = "Overview", changes = "Changes"
        var id: String { rawValue }
    }

    private static let refresh = Duration.seconds(30)

    public init() {}

    public var body: some View { content.hiddenWhileLocked() }

    @ViewBuilder private var content: some View {
        Group {
            if mode == .changes {
                ChangesView(period: comparisonPeriod)
            } else {
                VStack(spacing: 0) {
                    summary
                    HStack(spacing: Theme.Spacing.m) {
                        Spacer()
                        ChartLegendItem(name: "Received", color: Theme.incoming)
                        ChartLegendItem(name: "Sent", color: Theme.outgoing)
                    }
                    .padding(.horizontal, Theme.Spacing.l)
                    chart
                    Divider()
                    table
                }
            }
        }
        .frame(minWidth: 760, minHeight: 560)
        .navigationTitle("Statistics")
        .navigationSubtitle(mode == .changes ? comparisonPeriod.title : period.title)
        .toolbar {
            ToolbarItem(placement: .principal) {
                if mode == .changes {
                    Picker("Period", selection: $comparisonPeriod) {
                        ForEach(ComparisonPeriod.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .help("Compare the last day, 7 days or 30 days with the period of the same length before it")
                } else {
                    Picker("Period", selection: $period) {
                        ForEach(StatisticsPeriod.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Picker("View", selection: $mode) {
                    ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .help("Overview shows the traffic of a period, Changes compares it with the period before")
            }
            ToolbarItem(placement: .primaryAction) {
                Menu("Export Report…", systemImage: "square.and.arrow.up") {
                    ForEach(ComparisonPeriod.allCases) { p in
                        Button("\(p.heading)…") {
                            Task { if let error = model.exportReport(period: p) { model.lastError = error } }
                        }
                    }
                }
                .help("Save a PDF summary of the last day, 7 days or 30 days, with totals, top applications, servers and countries, blocked connections, findings and changes")
            }
        }
        .task(id: period) { await keepCurrent(period) }
    }

    private func keepCurrent(_ period: StatisticsPeriod) async {
        while !Task.isCancelled {
            let ledger = model.ledger
            let result = await Task.detached(priority: .userInitiated) { ledger.statistics(period) }.value
            guard !Task.isCancelled else { return }
            statistics = result
            try? await Task.sleep(for: Self.refresh)
        }
    }

    private var summary: some View {
        let totals = statistics.totals
        let samples = statistics.samples
        return HStack(spacing: Theme.Spacing.m) {
            StatTile(symbol: "arrow.down", label: "Received", value: Formatting.bytes(totals.bytesIn), color: Theme.incoming, values: samples.map { Double($0.bytesIn) })
            StatTile(symbol: "arrow.up", label: "Sent", value: Formatting.bytes(totals.bytesOut), color: Theme.outgoing, values: samples.map { Double($0.bytesOut) })
            StatTile(symbol: "link", label: "Connections", value: Formatting.count(totals.connections), color: Theme.accent, values: samples.map { Double($0.connections) })
            StatTile(symbol: "hand.raised.fill", label: "Blocked", value: Formatting.count(totals.denied), color: Theme.denied, values: samples.map { Double($0.denied) })
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(Theme.Spacing.l)
    }

    private var chart: some View {
        TimeBarChart(plot: statistics.plot, first: Theme.incoming, second: Theme.outgoing) { EmptyView() }
        .accessibilityElement()
        .accessibilityLabel("Traffic over time")
        .accessibilityChartDescriptor(statistics.chartDescriptor)
        .frame(height: 200)
        .padding(.horizontal, Theme.Spacing.l)
        .padding(.bottom, Theme.Spacing.m)
        .overlay {
            if statistics.samples.isEmpty { ContentUnavailableView("No Traffic Recorded", systemImage: "chart.bar") }
        }
    }

    private var table: some View {
        ListTable(statistics.apps, name: "statistics", label: "Applications", columns: [
            OutlineColumn(id: "application", title: "Application", ideal: 260, min: 120, order: KeyPathComparator(\.app.name)) {
                CellContent(parts: [CellContent.icon($0.app, size: 18), .text($0.app.name)], truncatesMiddle: true, help: $0.app.name)
            },
            OutlineColumn(id: "sent", title: "Sent", ideal: 100, min: 80, order: KeyPathComparator(\.bytesOut)) { .text(Formatting.bytes($0.bytesOut)) },
            OutlineColumn(id: "received", title: "Received", ideal: 100, min: 80, order: KeyPathComparator(\.bytesIn)) { .text(Formatting.bytes($0.bytesIn)) },
            OutlineColumn(id: "connections", title: "Connections", ideal: 100, min: 80, order: KeyPathComparator(\.connections)) { .text(Formatting.count($0.connections)) },
            OutlineColumn(id: "blocked", title: "Blocked", ideal: 90, min: 70, order: KeyPathComparator(\.denied)) { .text(Formatting.count($0.denied)) },
        ], fill: "application", sortedBy: KeyPathComparator(\.total, order: .reverse))
        .overlay {
            if statistics.apps.isEmpty { ContentUnavailableView("No Applications", systemImage: "app.dashed") }
        }
    }
}

private extension TrafficStatistics {
    var chartDescriptor: TimeBarChartDescriptor {
        let format: Date.FormatStyle = period.barUnit == .hour ? .dateTime.day().month(.abbreviated).hour().minute() : .dateTime.day().month(.abbreviated).year()
        return TimeBarChartDescriptor(
            title: "Traffic over time", summary: "\(Formatting.bytes(totals.bytesIn)) received and \(Formatting.bytes(totals.bytesOut)) sent",
            axis: "Data transferred", names: ("Received", "Sent"),
            points: samples.map { .init(label: $0.bucketStart.formatted(format), first: Double($0.bytesIn), second: Double($0.bytesOut)) },
            format: { Formatting.bytes(UInt64(max(0, $0))) })
    }

    var plot: TimeBarPlot {
        let calendar = Calendar.current, unit = period.barUnit
        let bars = samples.map { sample in
            TimeBarPlot.Bar(start: sample.bucketStart, end: calendar.date(byAdding: unit, value: 1, to: sample.bucketStart) ?? sample.bucketStart,
                            first: Double(sample.bytesIn), second: Double(sample.bytesOut))
        }
        return TimeBarPlot(bars: bars, times: { span in
            let count = max(1, Int((span.duration / (unit == .hour ? 3_600 : 86_400) / 8).rounded(.up)))
            let format: Date.FormatStyle = unit == .hour ? .dateTime.hour().minute() : .dateTime.day().month(.abbreviated)
            return calendar.marks(every: count, unit, in: span).map { ($0.addingTimeInterval(unit == .hour ? 1_800 : 43_200), $0.formatted(format)) }
        }, format: { Formatting.bytes(UInt64($0)) })
    }
}
