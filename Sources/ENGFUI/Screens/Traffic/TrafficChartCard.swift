import SwiftUI
import Charts
import Accessibility
import ENGFCore

struct TrafficChartCard: View {
    let data: TrafficChartData
    let title: String
    @Binding var measure: TrafficChartData.Measure
    @State private var hoverDate: Date?

    private static let received = "Received"
    private static let sent = "Sent"
    private static let denied = "Denied attempts"

    private var selected: TrafficChartData.Bucket? { hoverDate.flatMap(data.bucket(at:)) }

    private var legendItems: [(name: String, color: Color)] {
        var items = [(Self.received, Theme.incoming), (Self.sent, Theme.outgoing)]
        if data.hasDenied { items.append((Self.denied, Theme.denied)) }
        return items
    }

    var body: some View {
        SectionCard(title) {
            HStack(spacing: Theme.Spacing.m) {
                ForEach(legendItems, id: \.name) { item in
                    HStack(spacing: 5) {
                        RoundedRectangle(cornerRadius: 2).fill(item.color).frame(width: 8, height: 8)
                        Text(item.name).font(.caption).foregroundStyle(.secondary)
                    }
                    .accessibilityHidden(true)
                }
                Picker("Chart values", selection: $measure) {
                    ForEach(TrafficChartData.Measure.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
            }
        } content: {
            chart.frame(height: 260)
        }
    }

    private var chart: some View {
        let axis = data.axis
        return Chart {
            if let s = selected {
                RectangleMark(xStart: .value("Start", s.start), xEnd: .value("End", s.end))
                    .foregroundStyle(Color.primary.opacity(0.07))
                    .annotation(position: .top, spacing: 4, overflowResolution: .init(x: .fit(to: .chart), y: .disabled)) { tooltip(s) }
            }
            ForEach(data.buckets) { b in
                RectangleMark(xStart: .value("Start", b.barStart), xEnd: .value("End", b.barEnd),
                              yStart: .value("Bytes", 0), yEnd: .value("Received", b.received))
                    .foregroundStyle(by: .value("Series", Self.received))
                    .cornerRadius(1.5)
                RectangleMark(xStart: .value("Start", b.barStart), xEnd: .value("End", b.barEnd),
                              yStart: .value("Bytes", b.received), yEnd: .value("Total", b.total))
                    .foregroundStyle(by: .value("Series", Self.sent))
                    .cornerRadius(1.5)
                if b.sample.denied > 0 {
                    PointMark(x: .value("Time", b.middle), y: .value("Total", b.total))
                        .symbolSize(36)
                        .offset(y: -7)
                        .foregroundStyle(by: .value("Series", Self.denied))
                }
            }
        }
        .chartForegroundStyleScale(domain: legendItems.map(\.name), range: legendItems.map(\.color))
        .chartLegend(.hidden)
        .chartXScale(domain: data.domain ?? Date.now ... Date.now.addingTimeInterval(1))
        .chartXSelection(value: $hoverDate)
        .chartXAxis {
            AxisMarks(values: .stride(by: axis.component, count: axis.count)) { _ in
                AxisTick()
                AxisValueLabel(format: data.axisLabel, centered: axis.centered)
            }
        }
        .chartYAxis {
            AxisMarks(position: .leading) { value in
                AxisGridLine()
                AxisValueLabel {
                    if let v = value.as(Double.self) { Text(data.format(v)).monospacedDigit() }
                }
            }
        }
        .accessibilityChartDescriptor(TrafficChartDescriptor(data: data))
    }

    private func tooltip(_ b: TrafficChartData.Bucket) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(data.title(for: b)).font(.caption.weight(.semibold))
            tooltipRow("arrow.down", Self.received, data.format(b.received), Theme.incoming)
            tooltipRow("arrow.up", Self.sent, data.format(b.sent), Theme.outgoing)
            Text("\(Formatting.count(b.sample.connections)) connections" + (b.sample.denied > 0 ? ", \(Formatting.count(b.sample.denied)) denied" : ""))
                .font(.caption2).foregroundStyle(.secondary).tabularNumbers()
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous).strokeBorder(Theme.hairline.opacity(0.6)))
        .accessibilityHidden(true)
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
