import SwiftUI

struct LineChartPlot: Equatable {
    struct Series: Equatable, Identifiable {
        var id: String
        var title: String
        var color: Color
        var values: [(x: Double, y: Double)]

        static func == (a: Self, b: Self) -> Bool {
            a.id == b.id && a.title == b.title && a.color == b.color && a.values.elementsEqual(b.values) { $0.x == $1.x && $0.y == $1.y }
        }
    }

    struct Layer: Equatable, Identifiable {
        var id: String
        var color: Color
        var points: [ChartPoint]
        var peak: Double { points.map(\.y).max() ?? 0 }
    }

    let series: [Series]
    let layers: [Layer]
    let amounts: [TimeBarPlot.Label]
    let marks: [TimeBarPlot.Label]
    let domain: ClosedRange<Double>
    let top: Double

    init(series: [Series], intervals: Int = 4, marks: (ClosedRange<Double>) -> [(at: Double, text: String)], format: (Double) -> String) {
        let xs = series.flatMap { $0.values.map(\.x) }
        let low = xs.min() ?? 0, high = max(xs.max() ?? 1, low + 1)
        let steps = TimeBarPlot.steps(to: series.flatMap { $0.values.map(\.y) }.max() ?? 0, intervals: intervals)
        let top = steps.last ?? 1
        let width = high - low
        self.series = series
        self.domain = low...high
        self.top = top
        layers = series.map { one in
            Layer(id: one.id, color: one.color, points: one.values.map { ChartPoint(x: ($0.x - low) / width, y: max(0, $0.y) / top) })
        }
        amounts = steps.map { TimeBarPlot.Label(share: $0 / top, text: format($0)) }
        self.marks = marks(low...high).map { TimeBarPlot.Label(share: ($0.at - low) / width, text: $0.text) }.filter { (0...1).contains($0.share) }
    }
}

struct LineChart: View, @MainActor Equatable {
    let plot: LineChartPlot
    var isStraight = false
    var isFilled = false

    private static var axisHeight: CGFloat { 18 }
    private static var headroom: CGFloat { 6 }

    var body: some View {
        GeometryReader { geometry in
            let height = max(1, geometry.size.height - Self.axisHeight)
            HStack(alignment: .top, spacing: Theme.Spacing.row) {
                ChartAmounts(labels: plot.amounts, height: height, headroom: Self.headroom).equatable()
                VStack(spacing: 0) {
                    ZStack {
                        ChartGrid(shares: plot.amounts.map(\.share)).stroke(Color.primary.opacity(0.25), style: Theme.gridLine)
                        if isFilled {
                            ForEach(plot.layers) { layer in
                                ChartCurve(points: layer.points, isFilled: true, isStraight: isStraight).fill(Theme.areaGradient(layer.color, peak: layer.peak))
                            }
                        }
                        ForEach(plot.layers) { layer in
                            ChartCurve(points: layer.points, isFilled: false, isStraight: isStraight)
                                .stroke(layer.color, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                        }
                    }
                    .padding(.top, Self.headroom)
                    .frame(height: height)
                    ChartTimes(labels: plot.marks).equatable().frame(height: Self.axisHeight)
                }
            }
        }
    }
}

struct LineChartDescriptor: AXChartDescriptorRepresentable {
    let title: String
    let axes: (x: String, y: String)
    let plot: LineChartPlot
    let xFormat: @Sendable (Double) -> String
    let format: @Sendable (Double) -> String

    func makeChartDescriptor() -> AXChartDescriptor {
        let x = AXNumericDataAxisDescriptor(title: axes.x, range: plot.domain, gridlinePositions: [], valueDescriptionProvider: xFormat)
        let y = AXNumericDataAxisDescriptor(title: axes.y, range: 0...plot.top, gridlinePositions: [], valueDescriptionProvider: format)
        let series = plot.series.map { one in
            AXDataSeriesDescriptor(name: one.title, isContinuous: true, dataPoints: one.values.map { AXDataPoint(x: $0.x, y: $0.y) })
        }
        return AXChartDescriptor(title: title, summary: nil, xAxis: x, yAxis: y, additionalAxes: [], series: series)
    }

    func updateChartDescriptor(_ descriptor: AXChartDescriptor) {}
}
