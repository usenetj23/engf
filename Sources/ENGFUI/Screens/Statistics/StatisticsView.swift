import SwiftUI
import Charts
import ENGFCore

extension AppModel {
    public static let statisticsWindowID = "statistics"
}

public struct StatisticsView: View {
    @Environment(AppModel.self) private var model
    @State private var period = StatisticsPeriod.today
    @State private var statistics = TrafficStatistics.empty(.today)
    @State private var sortOrder = [KeyPathComparator(\AppStatistics.total, order: .reverse)]
    @State private var mode = Mode.overview
    @State private var comparisonPeriod = ComparisonPeriod.week

    private enum Mode: String, CaseIterable, Identifiable {
        case overview = "Overview", changes = "Changes"
        var id: String { rawValue }
    }

    private static let sent = "Sent"
    private static let received = "Received"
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
                    chart
                    Divider()
                    table
                }
            }
        }
        .frame(minWidth: 760, minHeight: 560)
        .navigationTitle("Statistics")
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
        return HStack(spacing: Theme.Spacing.xl) {
            figure("Received", Formatting.bytes(totals.bytesIn), Theme.incoming)
            figure("Sent", Formatting.bytes(totals.bytesOut), Theme.outgoing)
            figure("Connections", Formatting.count(totals.connections), .primary)
            figure("Blocked", Formatting.count(totals.denied), Theme.denied)
            Spacer()
        }
        .padding(Theme.Spacing.l)
    }

    private func figure(_ label: String, _ value: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.title3.weight(.semibold)).foregroundStyle(color).tabularNumbers()
        }
        .accessibilityElement(children: .combine)
    }

    private var chart: some View {
        Chart(statistics.samples) { s in
            BarMark(x: .value("Time", s.bucketStart, unit: period.barUnit), y: .value("Bytes", s.bytesIn))
                .foregroundStyle(by: .value("Series", Self.received))
            BarMark(x: .value("Time", s.bucketStart, unit: period.barUnit), y: .value("Bytes", s.bytesOut))
                .foregroundStyle(by: .value("Series", Self.sent))
        }
        .chartForegroundStyleScale([Self.received: Theme.incoming, Self.sent: Theme.outgoing])
        .chartYAxis {
            AxisMarks(position: .leading) { value in
                AxisGridLine()
                AxisValueLabel {
                    if let v = value.as(Double.self) { Text(Formatting.bytes(UInt64(max(v, 0)))).monospacedDigit() }
                }
            }
        }
        .frame(height: 240)
        .padding(.horizontal, Theme.Spacing.l)
        .padding(.bottom, Theme.Spacing.m)
        .overlay {
            if statistics.samples.isEmpty { ContentUnavailableView("No Traffic Recorded", systemImage: "chart.bar") }
        }
    }

    private var table: some View {
        Table(statistics.apps.sorted(using: sortOrder), sortOrder: $sortOrder) {
            TableColumn("Application", value: \.app.name) { row in
                HStack(spacing: Theme.Spacing.s) {
                    AppIconTile(app: row.app, size: 18)
                    Text(row.app.name).lineLimit(1).truncationMode(.middle)
                }
            }
            TableColumn("Sent", value: \.bytesOut) { Text(Formatting.bytes($0.bytesOut)).tabularNumbers() }
                .width(min: 80, ideal: 100)
            TableColumn("Received", value: \.bytesIn) { Text(Formatting.bytes($0.bytesIn)).tabularNumbers() }
                .width(min: 80, ideal: 100)
            TableColumn("Connections", value: \.connections) { Text(Formatting.count($0.connections)).tabularNumbers() }
                .width(min: 80, ideal: 100)
            TableColumn("Blocked", value: \.denied) { Text(Formatting.count($0.denied)).tabularNumbers() }
                .width(min: 70, ideal: 90)
        }
        .overlay {
            if statistics.apps.isEmpty { ContentUnavailableView("No Applications", systemImage: "app.dashed") }
        }
    }
}
