import ENGFCore
import SwiftUI

struct MonitorChartShapes: View {
    let layers: [MonitorChartLayer]
    @AppStorage(Self.opacityKey) private var opacity = Theme.areaOpacity
    static let opacityKey = "engf.monitor.chart.opacity"

    var body: some View {
        ZStack {
            ForEach(layers) { layer in
                ChartCurve(points: layer.points, isFilled: true)
                    .fill(Theme.areaGradient(layer.color, opacity: opacity, peak: layer.peak))
            }
            ForEach(layers) {
                ChartCurve(points: $0.points, isFilled: false).stroke($0.color, style: StrokeStyle(lineWidth: 1.5, lineJoin: .round))
            }
        }
    }
}

struct MonitorChartWithAxes<Overlay: View>: View {
    let chart: MonitorChart
    let data: MonitorChart.Data
    let hidden: Set<String>
    let softensPeaks: Bool
    @ViewBuilder let overlay: Overlay

    private static var timesHeight: CGFloat { 18 }
    private static var headroom: CGFloat { 6 }

    var body: some View {
        let scale = MonitorChartScale(chart, data: data, hidden: hidden, softensPeaks: softensPeaks)
        let layers = MonitorChartLayer.layers(chart, data: data, hidden: hidden, scale: scale)
        let speeds = scale.labels
        GeometryReader { geometry in
            let height = max(1, geometry.size.height - Self.timesHeight)
            HStack(alignment: .top, spacing: Theme.Spacing.row) {
                ChartAmounts(labels: speeds, height: height, headroom: Self.headroom)
                VStack(spacing: 0) {
                    ZStack {
                        ChartGrid(shares: speeds.map(\.share)).stroke(Color.primary.opacity(0.25), style: Theme.gridLine)
                        MonitorChartShapes(layers: layers)
                    }
                    .padding(.top, Self.headroom)
                    .frame(height: height)
                    .overlay { overlay }
                    .zIndex(1)
                    ChartTimes(labels: chart.times).frame(height: Self.timesHeight)
                }
            }
        }
    }
}

struct MonitorChartScale: Equatable {
    let top: Double
    let softensPeaks: Bool
    private let steps: [Double]

    init(_ chart: MonitorChart, data: MonitorChart.Data, hidden: Set<String>, softensPeaks: Bool, isRound: Bool = true) {
        let shown = chart.series.filter { !hidden.contains($0.id) }.map { $0.bytes(data) }
        let peak = chart.columns.seconds.indices.filter(chart.isDrawn).map { i in
            Double(shown.map { $0[i] }.max() ?? 0) / chart.columns.seconds[i]
        }.max() ?? 0
        steps = isRound ? TimeBarPlot.steps(to: peak) : []
        top = steps.last ?? peak
        self.softensPeaks = softensPeaks
    }

    func share(_ speed: Double) -> Double {
        guard top > 0 else { return 0 }
        return softensPeaks ? (speed / top).squareRoot() : speed / top
    }

    var labels: [TimeBarPlot.Label] { steps.map { .init(share: share($0), text: Formatting.rate($0)) } }
}

extension MonitorChart {
    var times: [TimeBarPlot.Label] {
        guard let first = columns.edges.first, let last = columns.edges.last, last > first else { return [] }
        return Calendar.current.timeMarks(in: DateInterval(start: first, end: last)).compactMap { mark in
            guard let share = share(of: mark.at), (0.02...0.98).contains(share) else { return nil }
            return TimeBarPlot.Label(share: share, text: mark.text)
        }
    }
}

struct MonitorChartLayer: Identifiable {
    let id: String
    let color: Color
    let points: [ChartPoint]
    var peak: Double { points.map(\.y).max() ?? 0 }

    static func layers(_ chart: MonitorChart, data: MonitorChart.Data, hidden: Set<String>, scale: MonitorChartScale) -> [MonitorChartLayer] {
        guard let first = chart.columns.edges.first, let last = chart.columns.edges.last, last > first else { return [] }
        let drawn = chart.columns.seconds.indices.filter(chart.isDrawn), width = last.timeIntervalSince(first)
        let shown = chart.series.filter { !hidden.contains($0.id) }.map { (series: $0, bytes: $0.bytes(data)) }
            .map { (series: $0.series, bytes: $0.bytes, total: $0.bytes.reduce(0, &+)) }
        return shown.sorted { $0.total > $1.total }.map { series, bytes, _ in
            MonitorChartLayer(id: series.id, color: series.ink.color, points: drawn.map {
                ChartPoint(x: chart.moment($0).timeIntervalSince(first) / width, y: scale.share(Double(bytes[$0]) / chart.columns.seconds[$0]))
            })
        }
    }
}
