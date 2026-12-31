import Testing
import Foundation
@testable import ENGFCore

@Suite("Capture process table")
struct CaptureProcessTableTests {
    private let shell = CaptureResponsible(path: "/bin/zsh", signingID: "com.apple.zsh", isPlatformBinary: true)
    private let tool = CaptureResponsible(path: "/usr/sbin/tcpdump", signingID: "com.apple.tcpdump", isPlatformBinary: true)
    private let app = CaptureResponsible(path: "", signingID: "io.example.app", teamID: "ABCDE12345")

    @Test func aLookupNeedsTheSameExecution() {
        let table = CaptureProcessTable()
        table.executed(pid: 10, version: 3, as: shell)
        #expect(table.lookup(pid: 10, version: 3) == shell)
        #expect(table.lookup(pid: 10, version: 4) == nil)
        #expect(table.lookup(pid: 11, version: 3) == nil)
    }

    @Test func forkThenExecLeavesOneEntryAndExitClearsIt() {
        let table = CaptureProcessTable()
        table.executed(pid: 10, version: 1, as: shell)
        table.forked(child: 20, childVersion: 7, parent: 10, parentVersion: 1)
        #expect(table.lookup(pid: 20, version: 7) == shell)
        table.executed(pid: 20, version: 8, as: tool)
        #expect(table.lookup(pid: 20, version: 8) == tool)
        #expect(table.count == 2)
        table.exited(pid: 20, version: 8)
        table.exited(pid: 10, version: 1)
        #expect(table.count == 0)
    }

    @Test func anExitOfAnOlderExecutionDoesNotRemoveTheNewOne() {
        let table = CaptureProcessTable()
        table.executed(pid: 30, version: 2, as: tool)
        table.exited(pid: 30, version: 1)
        #expect(table.lookup(pid: 30, version: 2) == tool)
    }

    @Test func aForkOfAnUnknownParentLeavesNoStaleEntry() {
        let table = CaptureProcessTable()
        table.executed(pid: 40, version: 1, as: tool)
        table.forked(child: 40, childVersion: 5, parent: 99, parentVersion: 1)
        #expect(table.lookup(pid: 40, version: 5) == nil && table.count == 0)
    }

    @Test func aFullTableDropsItsOldestEntriesOnly() {
        let table = CaptureProcessTable()
        for pid in 0..<Int32(CaptureProcessTable.capacity) { table.executed(pid: pid, version: 1, as: shell) }
        table.executed(pid: Int32(CaptureProcessTable.capacity), version: 1, as: tool)
        #expect(table.count == CaptureProcessTable.capacity - CaptureProcessTable.evictionBatch + 1)
        #expect(table.lookup(pid: 0, version: 1) == nil)
        #expect(table.lookup(pid: Int32(CaptureProcessTable.capacity - 1), version: 1) == shell)
        #expect(table.lookup(pid: Int32(CaptureProcessTable.capacity), version: 1) == tool)
        for _ in 0..<3 { for pid in 0..<Int32(100) { table.executed(pid: pid, version: 2, as: shell) } }
        #expect(table.count <= CaptureProcessTable.capacity)
    }

    @Test func aVouchHoldsForThatExecutionUntilItEnds() {
        let table = CaptureProcessTable()
        table.executed(pid: 50, version: 4, as: shell)
        table.vouch(pid: 50, version: 4, as: app)
        #expect(table.lookup(pid: 50, version: 4) == app)
        #expect(table.lookup(pid: 50, version: 5) == nil)
        table.exited(pid: 50, version: 4)
        #expect(table.lookup(pid: 50, version: 4) != app)
    }

    @Test func anExecutionThatEndedAnswersForAShortTime() {
        let table = CaptureProcessTable(), grace = CaptureProcessTable.grace
        table.executed(pid: 70, version: 1, as: shell, at: 100)
        table.executed(pid: 70, version: 2, as: tool, at: 101)
        #expect(table.lookup(pid: 70, version: 1, at: 101) == shell && table.lookup(pid: 70, version: 2, at: 101) == tool)
        table.exited(pid: 70, version: 2, at: 102)
        #expect(table.count == 0)
        #expect(table.lookup(pid: 70, version: 2, at: 102 + grace) == tool)
        #expect(table.lookup(pid: 70, version: 1, at: 101.5 + grace) == nil)
        #expect(table.lookup(pid: 70, version: 2, at: 102.5 + grace) == nil)
        table.executed(pid: 71, version: 3, as: shell, at: 110)
        #expect(table.storedCount == 1)
    }

    @Test func aPidUsedAgainNeverAnswersForTheProgramBefore() {
        let table = CaptureProcessTable()
        table.executed(pid: 80, version: 1, as: shell, at: 100)
        table.exited(pid: 80, version: 1, at: 100)
        #expect(table.lookup(pid: 80, version: 2, at: 100) == nil)
        table.executed(pid: 80, version: 2, as: tool, at: 100)
        #expect(table.lookup(pid: 80, version: 2, at: 100) == tool)
    }

    @Test func aFullTableDropsEndedExecutionsFirst() {
        let table = CaptureProcessTable()
        table.executed(pid: 1, version: 1, as: shell, at: 100)
        for pid in 2...Int32(CaptureProcessTable.capacity) {
            table.executed(pid: pid, version: 1, as: tool, at: 100)
            table.exited(pid: pid, version: 1, at: 100)
        }
        table.executed(pid: 1_000_000, version: 1, as: tool, at: 100)
        #expect(table.storedCount <= CaptureProcessTable.capacity)
        #expect(table.lookup(pid: 1, version: 1, at: 100) == shell)
    }

    @Test func whatTheKernelSaidNeverReplacesAnEvent() {
        let table = CaptureProcessTable()
        table.executed(pid: 90, version: 6, as: tool)
        table.learned(RunningProcess(pid: 90, version: 5, program: shell))
        table.learned(RunningProcess(pid: 90, version: 6, program: shell))
        #expect(table.lookup(pid: 90, version: 6) == tool && table.lookup(pid: 90, version: 5) == nil)
        table.learned(RunningProcess(pid: 90, version: 8, program: shell))
        #expect(table.lookup(pid: 90, version: 8) == shell)
        table.learned(RunningProcess(pid: 91, version: 2, program: shell))
        table.forked(child: 92, childVersion: 9, parent: 91, parentVersion: 2)
        #expect(table.lookup(pid: 92, version: 9) == shell)
    }

    @Test func aVouchForAProcessSeenBeforeTheExtensionEndsWithItsProgram() {
        let table = CaptureProcessTable()
        table.vouch(pid: 60, version: 9, as: app)
        #expect(table.lookup(pid: 60, version: 9) == app)
        table.forked(child: 61, childVersion: 2, parent: 60, parentVersion: 9)
        #expect(table.lookup(pid: 61, version: 2) == app)
        #expect(table.lookup(pid: 60, version: 10) == nil)
        table.exited(pid: 60, version: 9)
        #expect(table.lookup(pid: 60, version: 10) == nil)
        table.vouch(pid: 62, version: 1, as: app)
        table.forget(pid: 62)
        #expect(table.lookup(pid: 62, version: 1) == nil)
        let own = getpid()
        table.vouch(pid: own, as: app)
        #expect(KernelIdentity.read(pid: own).map { table.lookup(pid: own, version: $0.version) } == app)
        table.vouch(pid: .max, as: app)
        #expect(table.lookup(pid: .max, version: 0) == nil)
    }
}
