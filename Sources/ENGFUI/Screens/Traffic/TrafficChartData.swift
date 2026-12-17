import Foundation
import ENGFCore

struct TrafficChartData: Equatable {
    enum Measure: String, CaseIterable, Identifiable {
        case data = "Data", rate = "Rate"
        var id: String { rawValue }
    }

    struct Bucket: Identifiable, Equatable {
        let sample: TrafficSample
        let end: Date
        var divisor: Double = 1
        var previous: Double?
        var id: Date { sample.bucketStart }
        var start: Date { sample.bucketStart }
        var received: Double { Double(sample.bytesIn) / divisor }
        var sent: Double { Double(sample.bytesOut) / divisor }
        var total: Double { received + sent }
        var allowed: Double { Double(max(0, sample.connections - sample.denied)) }
        var connections: Double { Double(max(sample.connections, sample.denied)) }
    }

    let range: TrafficRange
    let measure: Measure
    let buckets: [Bucket]
    let hasBytes: Bool

    init(range: TrafficRange, samples: [TrafficSample], previous: [TrafficSample] = [], measure: Measure = .data, calendar: Calendar = .current) {
        self.range = range
        self.measure = measure
        let sorted = samples.sorted { $0.bucketStart < $1.bucketStart }
        var out: [Bucket] = []
        out.reserveCapacity(sorted.count)
        for (i, s) in sorted.enumerated() {
            let end: Date
            if i + 1 < sorted.count { end = sorted[i + 1].bucketStart }
            else {
                switch range {
                case .m12: end = calendar.date(byAdding: .month, value: 1, to: s.bucketStart) ?? s.bucketStart.addingTimeInterval(2_592_000)
                case .d7, .d30: end = calendar.date(byAdding: .day, value: 1, to: s.bucketStart) ?? s.bucketStart.addingTimeInterval(86_400)
                default: end = s.bucketStart.addingTimeInterval(TimeInterval(range.resolution.rawValue))
                }
            }
            let seconds = max(1, end.timeIntervalSince(s.bucketStart))
            let divisor = measure == .rate ? seconds : 1
            let before = previous.count == sorted.count ? Double(previous[i].bytesIn &+ previous[i].bytesOut) / divisor : nil
            out.append(Bucket(sample: s, end: end, divisor: divisor, previous: before))
        }
        buckets = out
        hasBytes = sorted.contains { $0.bytesIn + $0.bytesOut > 0 }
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
        buckets.first { $0.start <= date && date < $0.end }
    }

    func title(for bucket: Bucket) -> String {
        let d = bucket.start
        switch range {
        case .m5: return d.formatted(.dateTime.hour().minute().second())
        case .m15, .h1: return d.formatted(.dateTime.hour().minute())
        case .h24: return d.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated).hour().minute())
        case .d7, .d30: return d.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated))
        case .m12: return d.formatted(.dateTime.month(.wide).year())
        }
    }

    var axis: (component: Calendar.Component, count: Int, centered: Bool) {
        switch range {
        case .m5: (.minute, 1, false)
        case .m15: (.minute, 3, false)
        case .h1: (.minute, 10, false)
        case .h24: (.hour, 4, false)
        case .d7: (.day, 1, true)
        case .d30: (.day, 5, true)
        case .m12: (.month, 1, true)
        }
    }

    var axisLabel: Date.FormatStyle {
        switch range {
        case .m5, .m15, .h1, .h24: .dateTime.hour().minute()
        case .d7: .dateTime.weekday(.abbreviated)
        case .d30: .dateTime.day().month(.abbreviated)
        case .m12: .dateTime.month(.abbreviated)
        }
    }

    func accessibilityLabel(for bucket: Bucket) -> String { title(for: bucket) }
}
