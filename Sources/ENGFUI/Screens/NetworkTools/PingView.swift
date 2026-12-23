import SwiftUI
import ENGFCore

struct PingView: View {
    @Bindable var ping: PingModel

    var body: some View {
        VStack(spacing: 0) {
            controls
            chart
            Divider()
            table
        }
    }

    private var controls: some View {
        HStack {
            TextField("Another host", text: $ping.customHost, prompt: Text("IPv4 address"))
                .frame(maxWidth: 220)
                .disabled(ping.isRunning)
                .help("An IPv4 address to ping as well as the router, 1.1.1.1 and the first DNS resolver")
            if !ping.isCustomHostValid {
                Text("Not an IPv4 address").foregroundStyle(Theme.denied)
            }
            if let error = ping.errorText {
                Text(error).foregroundStyle(Theme.denied).lineLimit(1)
            }
            Spacer()
            if ping.isRunning {
                Button("Stop") { ping.stop() }
                    .keyboardShortcut(.defaultAction)
                    .help("Stop sending pings")
            } else {
                Button("Start") { ping.start() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!ping.isCustomHostValid)
                    .help("Send one ICMP echo request a second to the router and the internet host until you stop")
            }
        }
        .padding(Theme.Spacing.l)
    }

    private var chart: some View {
        PingChart(series: ping.series)
            .frame(height: 260)
            .padding(.horizontal, Theme.Spacing.l)
            .padding(.bottom, Theme.Spacing.m)
            .overlay {
                if ping.series.isEmpty { ContentUnavailableView("No Pings Sent", systemImage: "waveform.path.ecg") }
            }
    }

    private var table: some View {
        func time(_ id: String, _ title: String, help: String? = nil, _ value: @escaping (LatencySummary) -> Double?) -> OutlineColumn<PingSeries> {
            OutlineColumn(id: id, title: title, ideal: 84, min: 60, help: help ?? "", order: nil) { .text(LatencyFormat.milliseconds(value($0.summary))) }
        }
        return ListTable(ping.series, name: "ping", label: "Targets", columns: [
            OutlineColumn(id: "target", title: "Target", ideal: 140, min: 90, order: nil) { .text($0.target.title) },
            OutlineColumn(id: "address", title: "Address", ideal: 130, min: 100, help: "", order: nil) { .text($0.target.address) },
            time("min", "Min") { $0.minimum }, time("average", "Average") { $0.average }, time("max", "Max") { $0.worst },
            time("jitter", "Jitter", help: "Mean difference between the round trips of pings that follow each other") { $0.jitter },
            OutlineColumn(id: "loss", title: "Loss", ideal: 70, min: 50, order: nil) {
                .text(LatencyFormat.percent($0.summary.lossPercent), color: ($0.summary.lossPercent ?? 0) == 0 ? .labelColor : NSColor(Theme.denied))
            },
            OutlineColumn(id: "sent", title: "Sent", ideal: 70, min: 50, help: "", order: nil) { .text(String($0.summary.attempts)) },
        ], fill: "target")
    }
}

struct PingChart: View {
    let series: [PingSeries]

    var body: some View {
        let plot = Self.plot(series)
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            LineChart(plot: plot, isStraight: true).equatable()
            ChartLegend(items: plot.series.map { ChartLegend.Item(id: $0.id, title: $0.title, color: $0.color) })
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Round trips")
        .accessibilityValue(series.map { "\($0.target.title): \(LatencyFormat.milliseconds($0.summary.average))" }.joined(separator: ", "))
        .accessibilityChartDescriptor(LineChartDescriptor(title: "Round trips", axes: ("Seconds", "Round trip (ms)"), plot: plot,
                                                              xFormat: { "\(Int($0)) s" }, format: Self.milliseconds))
    }

    static func plot(_ series: [PingSeries]) -> LineChartPlot {
        let lines = series.enumerated().map { index, one in
            LineChartPlot.Series(id: one.id, title: one.target.title, color: Theme.chartSlots[index % Theme.chartSlots.count],
                                 values: one.answered.map { (x: Double($0.second), y: $0.milliseconds) })
        }
        return LineChartPlot(series: lines, marks: secondMarks, format: milliseconds)
    }

    static func secondMarks(_ range: ClosedRange<Double>) -> [(at: Double, text: String)] {
        let width = range.upperBound - range.lowerBound
        guard width > 0, width.isFinite else { return [] }
        let step = Self.markSteps.first { width / $0 <= Self.mostMarks } ?? Self.markSteps[Self.markSteps.count - 1]
        let isLong = range.upperBound >= 60
        return stride(from: (range.lowerBound / step).rounded(.up) * step, through: range.upperBound, by: step).map { second in
            let whole = Int(second)
            return (at: second, text: isLong ? String(format: "%d:%02d", whole / 60, whole % 60) : "\(whole) s")
        }
    }

    private static let markSteps: [Double] = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600]
    private static let mostMarks = 6.0

    nonisolated static func milliseconds(_ value: Double) -> String { "\(value.formatted(.number.precision(.fractionLength(0...1)))) ms" }
}
