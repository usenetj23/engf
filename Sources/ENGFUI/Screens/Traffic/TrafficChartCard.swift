import SwiftUI
import Accessibility
import ENGFCore

struct TrafficChartCard: View {
    let data: TrafficChartData
    let title: String
    let spikes: [TrafficSpike]
    @Binding var measure: TrafficChartData.Measure
    let onOpen: (TrafficSpike) -> Void

    var body: some View {
        SectionCard(title, symbol: "chart.bar.fill") {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: Theme.Spacing.m) { legend; picker }
                picker
            }
        } content: {
            let plot = data.plot(marked: spikes.map(\.start))
            TimeBarChart(plot: plot, first: Theme.incoming, second: Theme.outgoing) { TrafficChartRuler(data: data, plot: plot) }
                .frame(height: 260)
                .zIndex(1)
                .accessibilityElement()
                .accessibilityLabel("Traffic over time")
                .accessibilityChartDescriptor(TrafficChartDescriptor(data: data))
            if !spikes.isEmpty { TrafficSpikeList(spikes: spikes, data: data, onOpen: onOpen) }
        }
    }

    @ViewBuilder private var legend: some View {
        ChartLegendItem(name: "Received", color: Theme.incoming)
        ChartLegendItem(name: "Sent", color: Theme.outgoing)
        if data.buckets.contains(where: { $0.previous != nil }) {
            ChartLegendItem(name: data.range.previousTitle.capitalizedFirst, color: .secondary, isLine: true)
        }
    }

    private var picker: some View {
        Picker("Chart values", selection: $measure) {
            ForEach(TrafficChartData.Measure.allCases) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .fixedSize()
    }
}

private extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}

struct TrafficChartRuler: View {
    let data: TrafficChartData
    let plot: TimeBarPlot
    @State private var hovered: Date?
    @State private var width: CGFloat = 0

    var body: some View {
        GeometryReader { geometry in
            let size = geometry.size
            ZStack(alignment: .topLeading) {
                Rectangle().fill(.clear).contentShape(Rectangle())
                if let bucket = hovered.flatMap(data.bucket(at:)) {
                    let from = plot.share(of: bucket.start) * size.width, to = plot.share(of: bucket.end) * size.width
                    Rectangle().fill(.primary.opacity(0.07)).frame(width: max(0, to - from), height: size.height).offset(x: from)
                    tooltip(bucket)
                        .fixedSize()
                        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
                        .offset(x: min(max((from + to - width) / 2, 0), max(0, size.width - width)))
                }
            }
            .onContinuousHover { phase in
                let next: Date? = if case .active(let point) = phase, size.width > 0 { data.bucket(at: plot.date(at: point.x / size.width))?.start } else { nil }
                if next != hovered { hovered = next }
            }
        }
    }

    private func tooltip(_ b: TrafficChartData.Bucket) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(data.title(for: b)).font(.caption.weight(.semibold))
            tooltipRow("arrow.down", "Received", data.format(b.received), Theme.incoming)
            tooltipRow("arrow.up", "Sent", data.format(b.sent), Theme.outgoing)
            if let previous = b.previous {
                tooltipRow("clock.arrow.circlepath", "Period before", data.format(previous), .secondary)
            }
            Text("\(Formatting.count(b.sample.connections)) connections" + (b.sample.denied > 0 ? ", \(Formatting.count(b.sample.denied)) denied" : ""))
                .font(.caption2).foregroundStyle(.secondary).tabularNumbers()
        }
        .chartTooltip()
    }

    private func tooltipRow(_ symbol: String, _ name: String, _ value: String, _ color: Color) -> some View {
        HStack(spacing: 6) {
            Image(systemName: symbol).font(.caption2.weight(.bold)).foregroundStyle(color).frame(width: 10)
            Text(name).font(.caption).foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value).font(.caption.weight(.medium)).tabularNumbers()
        }
    }
}

struct TrafficChartDescriptor: AXChartDescriptorRepresentable {
    let data: TrafficChartData

    func makeChartDescriptor() -> AXChartDescriptor {
        let labels = data.buckets.map { data.accessibilityLabel(for: $0) }
        let top = max(data.buckets.map(\.total).max() ?? 0, 1)
        let x = AXCategoricalDataAxisDescriptor(title: "Time", categoryOrder: labels)
        let data = data
        let y = AXNumericDataAxisDescriptor(title: data.measure == .rate ? "Transfer rate" : "Data transferred", range: 0 ... top, gridlinePositions: []) { data.format($0) }
        func series(_ name: String, _ value: (TrafficChartData.Bucket) -> Double) -> AXDataSeriesDescriptor {
            AXDataSeriesDescriptor(name: name, isContinuous: false,
                                   dataPoints: zip(labels, data.buckets).map { AXDataPoint(x: $0, y: value($1)) })
        }
        let totalIn = data.buckets.reduce(UInt64(0)) { $0 + $1.sample.bytesIn }
        let totalOut = data.buckets.reduce(UInt64(0)) { $0 + $1.sample.bytesOut }
        return AXChartDescriptor(title: data.measure == .rate ? "Rate over time" : "Data over time",
                                 summary: "\(Formatting.bytes(totalIn)) received and \(Formatting.bytes(totalOut)) sent, \(data.range.title.lowercased())",
                                 xAxis: x, yAxis: y, additionalAxes: [],
                                 series: [series("Received", \.received), series("Sent", \.sent)])
    }

    func updateChartDescriptor(_ descriptor: AXChartDescriptor) {}
}
