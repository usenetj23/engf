import SwiftUI
import ENGFCore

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

    private func tooltip(_ bucket: TrafficChartData.Bucket) -> some View {
        let connections = Formatting.count(bucket.sample.connections)
        let denied = bucket.sample.denied > 0 ? ", \(Formatting.count(bucket.sample.denied)) denied" : ""
        return VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(data.title(for: bucket))
                .font(.caption.weight(.semibold))
            TooltipValue(symbol: "arrow.down", name: "Received", value: data.format(bucket.received), color: Theme.incoming)
            TooltipValue(symbol: "arrow.up", name: "Sent", value: data.format(bucket.sent), color: Theme.outgoing)
            if let previous = bucket.previous {
                TooltipValue(symbol: "clock.arrow.circlepath", name: "Period before", value: data.format(previous), color: .secondary)
            }
            Text("\(connections) connections\(denied)")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .tabularNumbers()
        }
        .chartTooltip()
    }
}

private struct TooltipValue: View {
    let symbol: String, name: String, value: String, color: Color

    var body: some View {
        HStack(spacing: Theme.Spacing.row) {
            Image(systemName: symbol)
                .font(.caption2.weight(.bold))
                .foregroundStyle(color)
                .frame(width: 10)
            Text(name)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer(minLength: Theme.Spacing.m)
            Text(value)
                .font(.caption.weight(.medium))
                .tabularNumbers()
        }
    }
}
