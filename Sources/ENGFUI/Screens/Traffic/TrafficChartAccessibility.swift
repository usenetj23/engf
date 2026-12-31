import Accessibility
import ENGFCore
import SwiftUI

extension TrafficChartData: AXChartDescriptorRepresentable {
    func makeChartDescriptor() -> AXChartDescriptor {
        let names = buckets.map(accessibilityLabel(for:))
        let isRate = measure == .rate
        let received = buckets.reduce(UInt64(0)) { $0 + $1.sample.bytesIn }
        let sent = buckets.reduce(UInt64(0)) { $0 + $1.sample.bytesOut }
        let series = [(tr("Received"), \Bucket.received), (tr("Sent"), \Bucket.sent)].map { name, value in
            AXDataSeriesDescriptor(name: name, isContinuous: false,
                                   dataPoints: zip(names, buckets).map { AXDataPoint(x: $0, y: $1[keyPath: value]) })
        }
        let amount = AXNumericDataAxisDescriptor(title: isRate ? tr("Transfer rate") : tr("Data transferred"),
                                                 range: 0 ... max(buckets.map(\.total).max() ?? 0, 1), gridlinePositions: [], valueDescriptionProvider: format)
        return AXChartDescriptor(
            title: isRate ? tr("Rate over time") : tr("Data over time"),
            summary: tr("\(Formatting.bytes(received)) received and \(Formatting.bytes(sent)) sent, \(range.phrase)"),
            xAxis: AXCategoricalDataAxisDescriptor(title: tr("Time"), categoryOrder: names), yAxis: amount, additionalAxes: [], series: series)
    }
}
