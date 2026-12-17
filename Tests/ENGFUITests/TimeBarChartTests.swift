import Foundation
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Time bar chart") struct TimeBarChartTests {
    private let start = Date(timeIntervalSince1970: 1_700_000_000)

    private func bar(_ hour: Double, _ first: Double, _ second: Double, before: Double? = nil) -> TimeBarPlot.Bar {
        .init(start: start.addingTimeInterval(hour * 3_600), end: start.addingTimeInterval((hour + 1) * 3_600), first: first, second: second, before: before)
    }

    @Test func theScaleHasRoundStepsAboveThePeak() {
        #expect(TimeBarPlot.steps(to: 4) == [0, 1, 2, 3, 4])
        #expect(TimeBarPlot.steps(to: 1_670) == [0, 500, 1_000, 1_500, 2_000])
        #expect(TimeBarPlot.steps(to: 0) == [0, 1])
        #expect(TimeBarPlot.steps(to: .nan) == [0, 1])
        for peak in stride(from: 0.3, to: 5_000, by: 7.7) {
            let steps = TimeBarPlot.steps(to: peak)
            #expect(steps.last! >= peak && (3...6).contains(steps.count))
        }
    }

    @Test func partsLieOnEachOtherAndEmptyOnesAreLeftOut() {
        let plot = TimeBarPlot(bars: [bar(0, 2, 2), bar(1, 0, 0, before: 1), bar(3, 1, 0)], marked: [start, start.addingTimeInterval(60)], times: { _ in [] }, format: { "\($0)" })
        #expect(plot.firsts.map(\.high) == [0.5, 0.25] && plot.seconds.count == 1)
        #expect(plot.seconds[0].low == 0.5 && plot.seconds[0].high == 1)
        #expect(plot.firsts[1].from > 0.75, "A missing hour leaves its place free")
        #expect(plot.line.map(\.y) == [0.25])
        #expect(plot.marks == [CGPoint(x: 0.125, y: 1)], "Only a bar that is there is numbered")
        #expect(plot.date(at: 0.25) == start.addingTimeInterval(3_600) && plot.share(of: start.addingTimeInterval(7_200)) == 0.5)
        #expect(TimeBarPlot(bars: [], times: { _ in [(start, "x")] }, format: { "\($0)" }).times.isEmpty)
    }

    @Test func timesAreNamedAtRoundHours() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "Europe/Warsaw"))
        let from = try #require(calendar.date(from: DateComponents(year: 2026, month: 12, day: 16, hour: 22)))
        let hours = calendar.marks(every: 4, .hour, in: DateInterval(start: from, duration: 86_400))
        #expect(hours.map { calendar.component(.hour, from: $0) } == [0, 4, 8, 12, 16, 20])
        #expect(calendar.marks(every: 5, .day, in: DateInterval(start: from, duration: 30 * 86_400)).count == 5 + 1)
        #expect(calendar.marks(every: 0, .day, in: DateInterval(start: from, duration: 86_400)).isEmpty)
    }
}
