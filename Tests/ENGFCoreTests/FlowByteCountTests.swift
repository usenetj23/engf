import Testing
@testable import ENGFCore

struct FlowByteCountTests {
    @Test func runningTotalsAddOnlyWhatIsNew() {
        let first = FlowByteCount().step(reportedReceived: 8_000, reportedSent: 600)
        #expect(first.added == FlowByteCount(received: 8_000, sent: 600))
        let second = first.next.step(reportedReceived: 11_000, reportedSent: 650)
        #expect(second.added == FlowByteCount(received: 3_000, sent: 50))
        #expect(second.next == FlowByteCount(received: 11_000, sent: 650))
    }

    @Test func aSecondClosingReportWithTheSameTotalsAddsNothing() {
        let counted = FlowByteCount(received: 105_152_557, sent: 1_718)
        #expect(counted.step(reportedReceived: 105_152_557, reportedSent: 1_718).added == FlowByteCount())
    }

    @Test func aSmallerOrZeroTotalNeverCountsAgain() {
        let counted = FlowByteCount(received: 6_000_000_000, sent: 10)
        let step = counted.step(reportedReceived: 0, reportedSent: 0)
        #expect(step.added == FlowByteCount())
        #expect(step.next == counted)
        #expect(counted.step(reportedReceived: 5_000, reportedSent: 20).added == FlowByteCount(received: 0, sent: 10))
    }
}
