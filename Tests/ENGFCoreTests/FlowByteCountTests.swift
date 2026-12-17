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

struct FlowProgressTests {
    private func transfer(_ total: Int, first: Int = 1) -> (counted: UInt64, looks: Int) {
        var progress = FlowProgress(), offset = 0, looks = 0
        while offset < total {
            offset += progress.pass(offset: offset, count: min(first, total - offset), outbound: false)
            looks += 1
        }
        return (progress.received ?? 0, looks)
    }

    @Test(arguments: [100_000, 2_000_000, 50_000_000, 5_000_000_000])
    func countsMostOfATransferWithFewLooks(total: Int) {
        let (counted, looks) = transfer(total)
        #expect(counted <= UInt64(total))
        #expect(Double(counted) >= Double(total) * 0.83)
        #expect(looks < 500)
    }

    @Test func directionsAreApart() {
        var progress = FlowProgress()
        #expect(!progress.counts(outbound: true) && !progress.counts(outbound: false))
        #expect(progress.pass(offset: 0, count: 700, outbound: true) == FlowProgress.smallestStep)
        #expect(progress.sent == 700 && progress.received == nil)
        #expect(progress.counts(outbound: true) && !progress.counts(outbound: false))
    }

    @Test func dataInHandAlwaysPassesAndOddInputIsHarmless() {
        var progress = FlowProgress()
        #expect(progress.pass(offset: 0, count: 1 << 20, outbound: false) == 1 << 20)
        #expect(progress.pass(offset: -5, count: -5, outbound: false) == FlowProgress.smallestStep)
        #expect(progress.received == 1 << 20)
        #expect(progress.pass(offset: Int.max, count: 10, outbound: false) == FlowProgress.largestStep)
        #expect(progress.received == UInt64(Int.max))
    }
}
