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
        #expect(table.lookup(pid: 20, version: 7) == nil)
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
        #expect(table.lookup(pid: 40, version: 1) == nil && table.lookup(pid: 40, version: 5) == nil)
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
        table.vouch(pid: 50, as: app)
        #expect(table.lookup(pid: 50, version: 4) == app)
        #expect(table.lookup(pid: 50, version: 5) == nil)
        table.exited(pid: 50, version: 4)
        #expect(table.lookup(pid: 50, version: 4) == nil)
    }

    @Test func aVouchForAProcessSeenBeforeTheExtensionEndsWithThePid() {
        let table = CaptureProcessTable()
        table.vouch(pid: 60, as: app)
        #expect(table.lookup(pid: 60, version: 9) == app)
        table.forked(child: 61, childVersion: 2, parent: 60, parentVersion: 9)
        #expect(table.lookup(pid: 61, version: 2) == app)
        table.exited(pid: 60, version: 9)
        #expect(table.lookup(pid: 60, version: 10) == nil)
        table.vouch(pid: 62, as: app)
        table.forget(pid: 62)
        #expect(table.lookup(pid: 62, version: 1) == nil)
    }
}
