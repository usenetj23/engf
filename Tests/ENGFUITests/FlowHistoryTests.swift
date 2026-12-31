import ENGFCore
import Testing
@testable import ENGFUI

@Suite struct FlowHistoryTests {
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
