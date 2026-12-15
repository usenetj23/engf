import SwiftUI
import Charts
import ENGFCore

public struct TrafficSparkline: View {
    let samples: [TrafficSample]
    let height: CGFloat

    var onSelect: ((Date, Date) -> Void)?
    @State private var drag: (from: CGFloat, to: CGFloat)?

    public init(samples: [TrafficSample], height: CGFloat = 64) { self.samples = samples; self.height = height }

    init(samples: [TrafficSample], height: CGFloat, onSelect: @escaping (Date, Date) -> Void) {
        self.init(samples: samples, height: height)
        self.onSelect = onSelect
    }

    public var body: some View {
        Chart {
            ForEach(samples) { s in
                AreaMark(x: .value("Time", s.bucketStart), y: .value("Bytes", Double(s.bytesIn)), series: .value("Direction", "In"))
                    .foregroundStyle(Theme.incoming.opacity(0.18)).interpolationMethod(.monotone)
                LineMark(x: .value("Time", s.bucketStart), y: .value("Bytes", Double(s.bytesIn)), series: .value("Direction", "In"))
                    .foregroundStyle(Theme.incoming).interpolationMethod(.monotone).lineStyle(StrokeStyle(lineWidth: 1.5))
                AreaMark(x: .value("Time", s.bucketStart), y: .value("Bytes", Double(s.bytesOut)), series: .value("Direction", "Out"))
                    .foregroundStyle(Theme.outgoing.opacity(0.22)).interpolationMethod(.monotone)
                LineMark(x: .value("Time", s.bucketStart), y: .value("Bytes", Double(s.bytesOut)), series: .value("Direction", "Out"))
                    .foregroundStyle(Theme.outgoing).interpolationMethod(.monotone).lineStyle(StrokeStyle(lineWidth: 1.5))
            }
        }
        .chartXAxis(.hidden)
        .chartYAxis(.hidden)
        .chartLegend(.hidden)
        .chartOverlay { proxy in
            if let onSelect { selector(proxy, onSelect: onSelect) }
        }
        .frame(height: height)
        .accessibilityLabel("Traffic over time")
        .accessibilityValue(summary)
    }

    private func selector(_ proxy: ChartProxy, onSelect: @escaping (Date, Date) -> Void) -> some View {
        GeometryReader { geometry in
            let origin = proxy.plotFrame.map { geometry[$0].minX } ?? 0
            ZStack(alignment: .leading) {
                Rectangle().fill(.clear).contentShape(Rectangle())
                if let drag {
                    Rectangle().fill(.tint.opacity(0.18))
                        .frame(width: abs(drag.to - drag.from))
                        .offset(x: min(drag.from, drag.to))
                }
            }
            .gesture(DragGesture(minimumDistance: 4)
                .onChanged { drag = ($0.startLocation.x, $0.location.x) }
                .onEnded { value in
                    drag = nil
                    let ends = [value.startLocation.x, value.location.x].map { min(max($0 - origin, 0), proxy.plotSize.width) }
                    if let from: Date = proxy.value(atX: ends.min() ?? 0), let to: Date = proxy.value(atX: ends.max() ?? 0) {
                        onSelect(from, to)
                    }
                })
        }
    }

    private var summary: String {
        let i = samples.reduce(0) { $0 + $1.bytesIn }, o = samples.reduce(0) { $0 + $1.bytesOut }
        return "\(Formatting.bytes(i)) received, \(Formatting.bytes(o)) sent"
    }
}

#Preview("Sparkline") {
    let m = AppModel.preview
    TrafficSparkline(samples: m.trafficSeries(for: .h1)).padding().frame(width: 520)
}
