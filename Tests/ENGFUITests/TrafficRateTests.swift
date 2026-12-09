import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Traffic rates") struct TrafficRateTests {
    private let start = Date(timeIntervalSince1970: 1_700_000_000)

    private func samples() -> [TrafficSample] {
        let width = TimeInterval(TrafficRange.m5.resolution.rawValue)
        return [TrafficSample(bucketStart: start, bytesIn: UInt64(width) * 100, bytesOut: UInt64(width) * 10),
                TrafficSample(bucketStart: start.addingTimeInterval(width), bytesIn: UInt64(width) * 400, bytesOut: UInt64(width) * 5)]
    }

    @Test func rateIsBytesDividedByTheBucketLength() {
        let data = TrafficChartData(range: .m5, samples: samples(), measure: .rate)
        #expect(data.buckets.map(\.received) == [100, 400])
        #expect(data.buckets.map(\.sent) == [10, 5])
        #expect(data.format(data.buckets[1].received) == Formatting.rate(400))
    }

    @Test func dataStaysInBytes() {
        let data = TrafficChartData(range: .m5, samples: samples())
        #expect(data.buckets.first?.received == Double(samples()[0].bytesIn))
        #expect(data.format(2_048) == Formatting.bytes(2_048))
    }

    @Test func peaksAreTakenPerDirection() {
        let data = TrafficChartData(range: .m5, samples: samples(), measure: .rate)
        #expect(data.peakReceived == 400)
        #expect(data.peakSent == 10)
        #expect(TrafficChartData(range: .m5, samples: [], measure: .rate).peakReceived == 0)
    }
}
