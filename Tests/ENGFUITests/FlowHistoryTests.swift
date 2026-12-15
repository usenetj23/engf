import Testing
@testable import ENGFUI

@Suite struct FlowHistoryTests {
    private func tick(_ history: inout FlowHistory, _ bytes: [String: RuleRate], seconds: Double = 1) -> Bool {
        history.add(bytes, seconds: seconds)
    }

    @Test func slotClosesAfterSixSecondsAsBytesPerSecond() {
        var history = FlowHistory()
        for _ in 0..<5 { #expect(!tick(&history, ["a": RuleRate(up: 60, down: 600)])) }
        #expect(history.slots.isEmpty)
        #expect(tick(&history, ["a": RuleRate(up: 60, down: 600)]))
        let rates = history.slots["a"]
        #expect(rates?.count == FlowHistory.slotCount)
        #expect(rates?.last == RuleRate(up: 60, down: 600))
        #expect(rates?.dropLast().allSatisfy { $0 == RuleRate() } == true)
    }

    @Test func quietSlotsShiftTheBarsLeft() {
        var history = FlowHistory()
        _ = tick(&history, ["a": RuleRate(down: 600)], seconds: 6)
        _ = tick(&history, [:], seconds: 6)
        let rates = history.slots["a"]
        #expect(rates?[FlowHistory.slotCount - 2] == RuleRate(down: 100))
        #expect(rates?.last == RuleRate())
    }

    @Test func connectionQuietForAWholeMinuteIsDropped() {
        var history = FlowHistory()
        _ = tick(&history, ["a": RuleRate(down: 6)], seconds: 6)
        for _ in 0..<(FlowHistory.slotCount - 1) { _ = tick(&history, [:], seconds: 6) }
        #expect(history.slots["a"] != nil)
        _ = tick(&history, [:], seconds: 6)
        #expect(history.slots.isEmpty)
    }

    @Test func groupSumsSlotBySlot() {
        let a = Array(repeating: RuleRate(up: 1, down: 2), count: FlowHistory.slotCount)
        let b = Array(repeating: RuleRate(up: 3, down: 4), count: FlowHistory.slotCount)
        let sum = FlowHistory.sum([a, [], b])
        #expect(sum.count == FlowHistory.slotCount)
        #expect(sum.allSatisfy { $0 == RuleRate(up: 4, down: 6) })
        #expect(FlowHistory.sum([[], []]).isEmpty)
    }

    @Test func bytesAddsUpTheMinute() {
        let history = Array(repeating: RuleRate(up: 1, down: 10), count: FlowHistory.slotCount)
        #expect(FlowHistory.bytes(history) == RuleRate(up: 60, down: 600))
    }
}
