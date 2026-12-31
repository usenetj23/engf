import Foundation
import ENGFCore

struct TrafficChartData: Equatable {
    enum Measure: String, CaseIterable, Identifiable {
        case data = "Data", rate = "Rate"
        var id: String { rawValue }
        var title: String { self == .data ? tr("Data") : tr("Rate") }
    }

    struct Bucket: Identifiable, Equatable {
        let sample: TrafficSample
        let end: Date
        var divisor: Double = 1
        var previous: Double?

        var start: Date { sample.bucketStart }
        var id: Date { start }
        var received: Double { Double(sample.bytesIn) / divisor }
        var sent: Double { Double(sample.bytesOut) / divisor }
        var total: Double { sent + received }
        var allowed: Double { Double(max(0, sample.connections - sample.denied)) }
        var connections: Double { Double(max(sample.connections, sample.denied)) }
    }

    let range: TrafficRange
    let measure: Measure
    let buckets: [Bucket]
    let hasBytes: Bool

    init(range: TrafficRange, samples: [TrafficSample], previous: [TrafficSample] = [], measure: Measure = .data, calendar: Calendar = .current) {
        let ordered = samples.sorted { $0.bucketStart < $1.bucketStart }
        let before = previous.count == ordered.count ? previous : nil
        var bars: [Bucket] = []
        bars.reserveCapacity(ordered.count)
        for (index, sample) in ordered.enumerated() {
            let next = ordered.indices.contains(index + 1) ? ordered[index + 1].bucketStart : nil
            let end = next ?? Self.end(of: sample.bucketStart, in: range, calendar: calendar)
            let divisor = measure == .rate ? max(1, end.timeIntervalSince(sample.bucketStart)) : 1
            let earlier = before.map { Double($0[index].bytesIn &+ $0[index].bytesOut) / divisor }
            bars.append(Bucket(sample: sample, end: end, divisor: divisor, previous: earlier))
        }
        (self.range, self.measure, buckets) = (range, measure, bars)
        hasBytes = ordered.contains { $0.bytesIn > 0 || $0.bytesOut > 0 }
    }

    private static func end(of start: Date, in range: TrafficRange, calendar: Calendar) -> Date {
        switch range {
        case .m12: calendar.date(byAdding: .month, value: 1, to: start) ?? start.addingTimeInterval(2_592_000)
        case .d7, .d30: calendar.date(byAdding: .day, value: 1, to: start) ?? start.addingTimeInterval(86_400)
        default: start.addingTimeInterval(TimeInterval(range.resolution.rawValue))
        }
    }

    var peakReceived: Double { buckets.map(\.received).max() ?? 0 }
    var peakSent: Double { buckets.map(\.sent).max() ?? 0 }

    func format(_ value: Double) -> String {
        measure == .rate ? Formatting.rate(value) : Formatting.bytes(UInt64(max(0, value)))
    }

    func plot(marked: [Date] = []) -> TimeBarPlot {
        TimeBarPlot(bars: buckets.map { .init(start: $0.start, end: $0.end, first: $0.received, second: $0.sent, before: $0.previous) },
                    marked: marked, times: times(in:), format: format)
    }

    var verdictPlot: TimeBarPlot {
        TimeBarPlot(bars: buckets.map { .init(start: $0.start, end: $0.end, first: $0.allowed, second: $0.connections - $0.allowed) },
                    times: times(in:)) { Formatting.count(Int($0)) }
    }

    private func times(in span: DateInterval) -> [(at: Date, text: String)] {
        let axis = axis, calendar = Calendar.current
        return calendar.marks(every: axis.count, axis.component, in: span).map { date in
            let middle = axis.centered ? calendar.dateInterval(of: axis.component, for: date).map { $0.start.addingTimeInterval($0.duration / 2) } : nil
            return (middle ?? date, date.formatted(axisLabel))
        }
    }

    func bucket(at date: Date) -> Bucket? {
        buckets.first { (date >= $0.start) && (date < $0.end) }
    }

    func title(for bucket: Bucket) -> String { bucket.start.formatted(style.title) }

    func accessibilityLabel(for bucket: Bucket) -> String { title(for: bucket) }

    var axis: (component: Calendar.Component, count: Int, centered: Bool) { style.axis }

    var axisLabel: Date.FormatStyle { style.label }

    private typealias Axis = (component: Calendar.Component, count: Int, centered: Bool)

    private var style: (title: Date.FormatStyle, axis: Axis, label: Date.FormatStyle) {
        let time = Date.FormatStyle.dateTime.hour().minute()
        let day = Date.FormatStyle.dateTime.weekday(.abbreviated).day().month(.abbreviated)
        return switch range {
        case .m5: (Date.FormatStyle.dateTime.hour().minute().second(), (.minute, 1, false), time)
        case .m15: (time, (.minute, 3, false), time)
        case .h1: (time, (.minute, 10, false), time)
        case .h24: (day.hour().minute(), (.hour, 4, false), time)
        case .d7: (day, (.day, 1, true), .dateTime.weekday(.abbreviated))
        case .d30: (day, (.day, 5, true), .dateTime.day().month(.abbreviated))
        case .m12: (.dateTime.month(.wide).year(), (.month, 1, true), .dateTime.month(.abbreviated))
        }
    }
}
