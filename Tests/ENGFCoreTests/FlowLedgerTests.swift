import Foundation
import Testing
@testable import ENGFCore

@Suite("Flow ledger") struct FlowLedgerTests {
    @Test func aCountedFlowPassesInStepsAndIsLetGoAtItsAge() {
        let ledger = FlowLedger(closedLimit: 16)
        let id = UUID()
        ledger.start(id, now: 0, outbound: false)
        #expect(ledger.counts(id, outbound: false) && !ledger.counts(id, outbound: true))
        #expect(ledger.pass(id, offset: 0, count: 100, outbound: false, now: 1, sniffing: false, inspecting: false) == .pass(16 << 10))
        #expect(ledger.pass(id, offset: 200, count: 100, outbound: false, now: 10, sniffing: false, inspecting: true) == .linger(16 << 20))
        #expect(ledger.pass(id, offset: 300, count: 100, outbound: false, now: 10, sniffing: false, inspecting: false) == .letGo)
    }

    @Test func reportsAddWhatTheStepsSawAndNothingTwice() {
        let ledger = FlowLedger(closedLimit: 16)
        let id = UUID()
        ledger.start(id, now: 0, outbound: true)
        _ = ledger.pass(id, offset: 0, count: 70_000, outbound: false, now: 0.5, sniffing: false, inspecting: false)
        #expect(ledger.report(id, totalIn: 1_000, totalOut: 10, closing: false, counts: true) == (70_000, 10))
        #expect(ledger.report(id, totalIn: 1_000, totalOut: 10, closing: true, counts: true) == (0, 0))
        #expect(!ledger.counts(id, outbound: false))
        #expect(ledger.report(UUID(), totalIn: 5, totalOut: 5, closing: false, counts: false) == (0, 0))
    }

    @Test func closedFlowsAreForgottenAfterTheirWindowOrForRoom() {
        let ledger = FlowLedger(closedLimit: 2)
        let first = UUID(), second = UUID()
        _ = ledger.report(first, totalIn: 1, totalOut: 1, closing: true, counts: true)
        #expect(!ledger.close(first, now: 0))
        #expect(ledger.prune(now: 1).isEmpty)
        #expect(ledger.prune(now: 6) == [first])
        #expect(ledger.countedFlows == 0)
        #expect(!ledger.close(first, now: 10))
        #expect(!ledger.close(second, now: 10))
        #expect(ledger.close(UUID(), now: 10))
    }
}
