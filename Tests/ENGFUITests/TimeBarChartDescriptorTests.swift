import Accessibility
import Testing
@testable import ENGFUI

@Suite("Bar chart for VoiceOver") @MainActor struct TimeBarChartDescriptorTests {
    @Test("each bar is a point in both series, in time order, on a scale up to the highest part")
    func pointsAndScale() {
        let chart = TimeBarChartDescriptor(title: "Traffic", summary: "Some", axis: "Data", names: ("Received", "Sent"),
                                           points: [.init(label: "9:00", first: 10, second: 4), .init(label: "10:00", first: 2, second: 30)],
                                           format: { "\(Int($0)) B" }).makeChartDescriptor()
        #expect(chart.series.map(\.name) == ["Received", "Sent"])
        #expect(chart.series.map(\.dataPoints.count) == [2, 2])
        #expect((chart.xAxis as? AXCategoricalDataAxisDescriptor)?.categoryOrder == ["9:00", "10:00"])
        #expect(chart.yAxis?.range == 0...30)
    }

    @Test("an empty chart still has a scale")
    func empty() {
        let chart = TimeBarChartDescriptor(title: "T", summary: "", axis: "A", names: ("a", "b"), points: [], format: { "\($0)" }).makeChartDescriptor()
        #expect(chart.yAxis?.range == 0...1)
        #expect(chart.series.map(\.dataPoints.count) == [0, 0])
    }
}
