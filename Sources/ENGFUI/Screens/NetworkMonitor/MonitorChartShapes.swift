import ENGFCore
import SwiftUI

struct MonitorChartShapes: View {
    let layers: [MonitorChartLayer]
    @AppStorage(Self.opacityKey) private var opacity = Theme.areaOpacity
    static let opacityKey = "engf.monitor.chart.opacity"

    var body: some View {
        ZStack {
            ForEach(layers) { layer in
                MonitorChartCurve(points: layer.points, isFilled: true)
                    .fill(Theme.areaGradient(layer.color, opacity: opacity, peak: layer.peak))
            }
            ForEach(layers) {
                MonitorChartCurve(points: $0.points, isFilled: false).stroke($0.color, style: StrokeStyle(lineWidth: 1.5, lineJoin: .round))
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
        let hour = 3_600.0, day = 86_400.0
        let (count, unit): (Int, Calendar.Component) = switch last.timeIntervalSince(first) {
        case ...(hour / 4): (1, .minute)
        case ...(hour / 2): (5, .minute)
        case ...(2 * hour): (10, .minute)
        case ...(8 * hour): (1, .hour)
        case ...(36 * hour): (4, .hour)
        case ...(4 * day): (12, .hour)
        case ...(12 * day): (1, .day)
        case ...(70 * day): (5, .day)
        case ...(800 * day): (1, .month)
        default: (1, .year)
        }
        let format = Self.format(unit, count)
        return Calendar.current.marks(every: count, unit, in: DateInterval(start: first, end: last)).compactMap { date in
            guard let share = share(of: date), (0.02...0.98).contains(share) else { return nil }
            return TimeBarPlot.Label(share: share, text: date.formatted(format))
        }
    }

    private static func format(_ unit: Calendar.Component, _ count: Int) -> Date.FormatStyle {
        switch unit {
        case .day: return .dateTime.day().month(.abbreviated)
        case .month: return .dateTime.month(.abbreviated)
        case .year: return .dateTime.year()
        default: return count == 12 ? .dateTime.day().month(.abbreviated).hour() : .dateTime.hour().minute()
        }
    }
}

struct MonitorChartLayer: Identifiable {
    struct Point: Equatable, Sendable {
        var x: Double
        var y: Double
    }

    let id: String
    let color: Color
    let points: [Point]
    var peak: Double { points.map(\.y).max() ?? 0 }

    static func layers(_ chart: MonitorChart, data: MonitorChart.Data, hidden: Set<String>, scale: MonitorChartScale) -> [MonitorChartLayer] {
        guard let first = chart.columns.edges.first, let last = chart.columns.edges.last, last > first else { return [] }
        let drawn = chart.columns.seconds.indices.filter(chart.isDrawn), width = last.timeIntervalSince(first)
        let shown = chart.series.filter { !hidden.contains($0.id) }.map { (series: $0, bytes: $0.bytes(data)) }
            .map { (series: $0.series, bytes: $0.bytes, total: $0.bytes.reduce(0, &+)) }
        return shown.sorted { $0.total > $1.total }.map { series, bytes, _ in
            MonitorChartLayer(id: series.id, color: series.ink.color, points: drawn.map {
                Point(x: chart.moment($0).timeIntervalSince(first) / width, y: scale.share(Double(bytes[$0]) / chart.columns.seconds[$0]))
            })
        }
    }
}

nonisolated struct MonitorChartCurve: Shape {
    let points: [MonitorChartLayer.Point]
    let isFilled: Bool

    func path(in rect: CGRect) -> Path {
        guard points.count > 1 else { return Path() }
        let inner = rect.insetBy(dx: 0, dy: 1)
        let place = { (x: Double, y: Double) in CGPoint(x: inner.minX + x * inner.width, y: inner.maxY - y * inner.height) }
        return Path { path in
            let curve = points.map { place($0.x, $0.y) }
            path.move(to: curve[0])
            add(curve, to: &path)
            guard isFilled else { return }
            path.addLine(to: place(points[points.count - 1].x, 0))
            path.addLine(to: place(points[0].x, 0))
            path.closeSubpath()
        }
    }

    private func add(_ curve: [CGPoint], to path: inout Path) {
        let slopes = zip(curve, curve.dropFirst()).map { $1.x == $0.x ? 0 : ($1.y - $0.y) / ($1.x - $0.x) }
        let tangents = curve.indices.map { i -> CGFloat in
            guard i > 0, i < slopes.count else { return slopes[min(i, slopes.count - 1)] }
            let a = slopes[i - 1], b = slopes[i]
            return a * b > 0 ? 2 * a * b / (a + b) : 0
        }
        for i in slopes.indices {
            let a = curve[i], b = curve[i + 1], third = (b.x - a.x) / 3
            if !isFilled, points[i].y == 0, points[i + 1].y == 0 {
                path.move(to: b)
                continue
            }
            path.addCurve(to: b, control1: CGPoint(x: a.x + third, y: a.y + third * tangents[i]),
                          control2: CGPoint(x: b.x - third, y: b.y - third * tangents[i + 1]))
        }
    }
}
