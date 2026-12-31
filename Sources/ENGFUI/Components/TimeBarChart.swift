import SwiftUI

struct TimeBarPlot: Equatable {
    struct Bar: Equatable {
        var start: Date
        var end: Date
        var first: Double
        var second: Double
        var before: Double?
    }

    struct Label: Equatable, Identifiable {
        var share: Double
        var text: String
        var id: Double { share }
    }

    struct Span: Equatable {
        var from: Double
        var to: Double
        var low: Double
        var high: Double
    }

    let domain: ClosedRange<Date>
    let firsts: [Span]
    let seconds: [Span]
    let line: [ChartPoint]
    let times: [Label]
    let amounts: [Label]
    let marks: [CGPoint]

    private static let gap = 0.08

    init(bars: [Bar], marked: [Date] = [], times: (DateInterval) -> [(at: Date, text: String)], format: (Double) -> String) {
        let start = bars.first?.start ?? .distantPast, end = max(bars.last?.end ?? start, start.addingTimeInterval(1))
        domain = start...end
        let length = end.timeIntervalSince(start)
        let share = { (date: Date) in date.timeIntervalSince(start) / length }
        let steps = Self.steps(to: bars.map { max($0.first + $0.second, $0.before ?? 0) }.max() ?? 0)
        let top = steps.last ?? 1
        var firsts: [Span] = [], seconds: [Span] = [], line: [ChartPoint] = []
        for bar in bars {
            let from = share(bar.start), to = share(bar.end), free = (to - from) * Self.gap
            if bar.first > 0 { firsts.append(Span(from: from + free, to: to - free, low: 0, high: bar.first / top)) }
            if bar.second > 0 { seconds.append(Span(from: from + free, to: to - free, low: bar.first / top, high: (bar.first + bar.second) / top)) }
            if let before = bar.before { line.append(.init(x: (from + to) / 2, y: before / top)) }
        }
        (self.firsts, self.seconds, self.line) = (firsts, seconds, line)
        self.times = bars.isEmpty ? [] : times(DateInterval(start: start, end: end)).map { Label(share: share($0.at), text: $0.text) }.filter { (0...1).contains($0.share) }
        amounts = steps.map { Label(share: $0 / top, text: format($0)) }
        marks = marked.compactMap { date in
            bars.first { $0.start == date }.map { CGPoint(x: (share($0.start) + share($0.end)) / 2, y: ($0.first + $0.second) / top) }
        }
    }

    static func steps(to peak: Double, intervals: Int = 4) -> [Double] {
        guard peak > 0, peak.isFinite else { return [0, 1] }
        let count = Double(max(intervals, 1))
        let power = pow(10, floor(log10(peak / count)))
        let step = ([1, 2, 2.5, 5, 10].first { $0 * power * count >= peak } ?? 10) * power
        return (0...Int((peak / step).rounded(.up))).map { Double($0) * step }
    }

    func date(at share: Double) -> Date { domain.lowerBound.addingTimeInterval(share * domain.upperBound.timeIntervalSince(domain.lowerBound)) }
    func share(of date: Date) -> Double { date.timeIntervalSince(domain.lowerBound) / domain.upperBound.timeIntervalSince(domain.lowerBound) }
}

struct TimeBarChart<Overlay: View>: View {
    let plot: TimeBarPlot
    let first: Color
    let second: Color
    @ViewBuilder let overlay: Overlay

    private static var axisHeight: CGFloat { 18 }

    var body: some View {
        GeometryReader { geometry in
            let height = max(1, geometry.size.height - Self.axisHeight)
            HStack(alignment: .top, spacing: Theme.Spacing.row) {
                ChartAmounts(labels: plot.amounts, height: height, headroom: plot.headroom).equatable()
                VStack(spacing: 0) {
                    TimeBarMarks(plot: plot, first: first, second: second).equatable().frame(height: height)
                        .overlay { overlay }
                        .zIndex(1)
                    ChartTimes(labels: plot.times).equatable().frame(height: Self.axisHeight)
                }
            }
        }
    }
}

extension TimeBarPlot {
    var headroom: CGFloat { marks.isEmpty ? 6 : 24 }
}

struct ChartAmounts: View, @MainActor Equatable {
    let labels: [TimeBarPlot.Label]
    let height: CGFloat
    let headroom: CGFloat

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            ForEach(labels) { label in
                Text(label.text).fixedSize().frame(height: 12).offset(y: 6 - label.share * (height - headroom))
            }
        }
        .font(.caption2).foregroundStyle(.secondary).monospacedDigit()
        .frame(height: height, alignment: .bottom)
        .accessibilityHidden(true)
    }
}

struct ChartTimes: View, @MainActor Equatable {
    let labels: [TimeBarPlot.Label]

    private static var edge: Double { 0.02 }

    var body: some View {
        GeometryReader { geometry in
            ForEach(labels) { label in
                let alignment: Alignment = label.share < Self.edge ? .leading : label.share > 1 - Self.edge ? .trailing : .center
                Text(label.text).fixedSize().frame(width: 0, alignment: alignment)
                    .position(x: label.share * geometry.size.width, y: geometry.size.height / 2 + 1)
            }
        }
        .font(.caption2).foregroundStyle(.secondary).monospacedDigit()
        .accessibilityHidden(true)
    }
}

private struct TimeBarMarks: View, @MainActor Equatable {
    let plot: TimeBarPlot
    let first: Color
    let second: Color

    var body: some View {
        GeometryReader { geometry in
            let height = geometry.size.height - plot.headroom
            ZStack(alignment: .topLeading) {
                ChartGrid(shares: plot.amounts.map(\.share)).stroke(Color.primary.opacity(0.25), style: Theme.gridLine)
                TimeBars(spans: plot.firsts).fill(Theme.barGradient(first))
                TimeBars(spans: plot.seconds).fill(Theme.barGradient(second))
                ChartCurve(points: plot.line, isFilled: false)
                    .stroke(Color.secondary, style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [4, 4]))
            }
            .frame(height: height)
            .offset(y: plot.headroom)
            ForEach(Array(plot.marks.enumerated()), id: \.offset) { index, mark in
                SpikeBadge(number: index + 1)
                    .position(x: mark.x * geometry.size.width, y: plot.headroom + (1 - mark.y) * height - 13)
            }
        }
    }
}

nonisolated struct ChartGrid: Shape {
    let shares: [Double]

    func path(in rect: CGRect) -> Path {
        Path { path in
            for share in shares {
                path.move(to: CGPoint(x: rect.minX, y: rect.maxY - share * rect.height))
                path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY - share * rect.height))
            }
        }
    }
}

nonisolated struct TimeBars: Shape {
    let spans: [TimeBarPlot.Span]

    func path(in rect: CGRect) -> Path {
        Path { path in
            for span in spans {
                let bar = CGRect(x: rect.minX + span.from * rect.width, y: rect.maxY - span.high * rect.height,
                                 width: max(1, (span.to - span.from) * rect.width), height: max(0.5, (span.high - span.low) * rect.height))
                let radius = min(3, bar.width / 2, bar.height / 2)
                path.addRoundedRect(in: bar, cornerSize: CGSize(width: radius, height: radius))
            }
        }
    }
}

extension Calendar {
    func marks(every count: Int, _ component: Calendar.Component, in span: DateInterval) -> [Date] {
        guard count > 0, var date = dateInterval(of: component, for: span.start)?.start else { return [] }
        if component == .second || component == .minute || component == .hour {
            date = self.date(byAdding: component, value: -(self.component(component, from: date) % count), to: date) ?? date
        }
        var found: [Date] = []
        while date < span.end, found.count < 500 {
            if date >= span.start { found.append(date) }
            guard let next = self.date(byAdding: component, value: count, to: date), next > date else { break }
            date = next
        }
        return found
    }
}

extension Calendar {
    func timeMarks(in span: DateInterval, withSeconds: Bool = false) -> [(at: Date, text: String)] {
        let minute = 60.0, hour = 3_600.0, day = 86_400.0
        let length = span.duration
        let (count, unit): (Int, Calendar.Component) = switch length {
        case ...10 where withSeconds: (2, .second)
        case ...30 where withSeconds: (5, .second)
        case ...90 where withSeconds: (15, .second)
        case ...(3 * minute) where withSeconds: (30, .second)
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
        let format = Self.markFormat(unit, count)
        return marks(every: count, unit, in: span).map { ($0, $0.formatted(format)) }
    }

    private static func markFormat(_ unit: Calendar.Component, _ count: Int) -> Date.FormatStyle {
        switch unit {
        case .second: return .dateTime.hour().minute().second()
        case .day: return .dateTime.day().month(.abbreviated)
        case .month: return .dateTime.month(.abbreviated)
        case .year: return .dateTime.year()
        default: return count == 12 ? .dateTime.day().month(.abbreviated).hour() : .dateTime.hour().minute()
        }
    }
}

struct TimeBarChartDescriptor: AXChartDescriptorRepresentable {
    struct Point {
        var label: String
        var first: Double
        var second: Double
    }

    let title: String
    let summary: String
    let axis: String
    let names: (first: String, second: String)
    let points: [Point]
    let format: @Sendable (Double) -> String

    func makeChartDescriptor() -> AXChartDescriptor {
        let labels = points.map(\.label)
        let top = max(points.map { max($0.first, $0.second) }.max() ?? 0, 1)
        let x = AXCategoricalDataAxisDescriptor(title: tr("Time"), categoryOrder: labels)
        let y = AXNumericDataAxisDescriptor(title: axis, range: 0 ... top, gridlinePositions: [], valueDescriptionProvider: format)
        func series(_ name: String, _ value: (Point) -> Double) -> AXDataSeriesDescriptor {
            AXDataSeriesDescriptor(name: name, isContinuous: false, dataPoints: points.map { AXDataPoint(x: $0.label, y: value($0)) })
        }
        return AXChartDescriptor(title: title, summary: summary, xAxis: x, yAxis: y, additionalAxes: [],
                                 series: [series(names.first, \.first), series(names.second, \.second)])
    }

    func updateChartDescriptor(_ descriptor: AXChartDescriptor) {}
}
