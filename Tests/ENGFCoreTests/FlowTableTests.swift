import Foundation
import Testing
@testable import ENGFCore

@Suite("Flow table") struct FlowTableTests {
    @Test func idsCrossTheBoundaryUnchanged() {
        for id in [UUID(), UUID(uuidString: "00000000-0000-0000-0000-000000000000")!, UUID(uuidString: "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")!] {
            let (high, low) = FlowTable.halves(id)
            #expect(FlowTable.uuid(high: high, low: low) == id)
        }
        let (high, low) = FlowTable.halves(UUID(uuidString: "01020304-0506-0708-090A-0B0C0D0E0F10")!)
        #expect(high == 0x0102_0304_0506_0708 && low == 0x090A_0B0C_0D0E_0F10)
    }

    @Test func cutFlowsGoFirstWhenRoomIsNeeded() {
        let table = FlowTable(capacity: 16)
        let ids = (0..<16).map { _ in UUID() }
        for (age, id) in ids.enumerated() { #expect(table.heard(id, now: Double(age)).isEmpty) }
        table.cut(ids[10])
        #expect(table.heard(ids[0], now: 100).isEmpty)
        #expect(table.heard(UUID(), now: 101) == [ids[10]])
    }

    @Test func liveQuietFlowsAreKeptUntilTheyAreIdleAndTheTableGrowsMeanwhile() {
        let table = FlowTable(capacity: 16)
        let ids = (0..<16).map { _ in UUID() }
        for id in ids { _ = table.heard(id, now: 0) }
        #expect(table.heard(UUID(), now: 60).isEmpty)
        #expect(table.count == 17 && table.overCapacity == 1)
        let evicted = table.heard(UUID(), now: FlowTable.idleAge + 31)
        #expect(evicted.count == 2 && Set(evicted).isSubset(of: Set(ids)))
    }

    @Test func aClosedFlowIsForgotten() {
        let table = FlowTable(capacity: 4)
        let id = UUID()
        _ = table.heard(id, now: 0)
        table.forget(id)
        #expect(table.count == 0)
    }
}
