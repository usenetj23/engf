import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Network Monitor snapshot diff") struct MonitorSnapshotDiffTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func flows(_ n: Int) -> [Connection] {
        (0..<n).map { i in T.flow(T.slack, host: "h\(i).example", ip: "203.0.113.\(i + 1)", sent: UInt64(i), ago: 5) }
    }

    @Test func firstSnapshotHasNothingNewOrGone() {
        var tracker = MonitorSnapshotTracker()
        let r = tracker.advance(to: ConnectionList(flows(3)), now: t0)
        #expect(r.newKeys.isEmpty && r.gone.isEmpty && r.nextExpiry == nil)
    }

    @Test func goneRowStaysForTheRetentionTimeThenDisappears() {
        var tracker = MonitorSnapshotTracker()
        let all = flows(3)
        _ = tracker.advance(to: ConnectionList(all), now: t0)
        let step = tracker.advance(to: ConnectionList(Array(all.dropLast())), now: t0.addingTimeInterval(1))
        #expect(step.gone.map(\.connection.id) == [all[2].id])
        let later = t0.addingTimeInterval(1 + MonitorSnapshotTracker.goneRetention - 0.5)
        #expect(tracker.advance(to: ConnectionList(Array(all.dropLast())), now: later).gone.map(\.connection.id) == [all[2].id])
        let after = t0.addingTimeInterval(1 + MonitorSnapshotTracker.goneRetention + 0.5)
        let end = tracker.advance(to: ConnectionList(Array(all.dropLast())), now: after)
        #expect(end.gone.isEmpty && end.nextExpiry == nil)
    }

    @Test func aReturningConnectionIsNoLongerGone() {
        var tracker = MonitorSnapshotTracker()
        let all = flows(2)
        _ = tracker.advance(to: ConnectionList(all), now: t0)
        _ = tracker.advance(to: ConnectionList([all[0]]), now: t0.addingTimeInterval(1))
        let back = tracker.advance(to: ConnectionList(all), now: t0.addingTimeInterval(2))
        #expect(back.gone.isEmpty)
    }

    @Test func newRowsAreMarkedBrieflyAndOnlyOnce() {
        var tracker = MonitorSnapshotTracker()
        let all = flows(3)
        _ = tracker.advance(to: ConnectionList(Array(all.prefix(2))), now: t0)
        let added = tracker.advance(to: ConnectionList(all), now: t0.addingTimeInterval(1))
        #expect(added.newKeys == [ConnectionKey.of(all[2].id)] && added.nextExpiry == t0.addingTimeInterval(1 + MonitorSnapshotTracker.newRetention))
        let still = tracker.advance(to: ConnectionList(all), now: t0.addingTimeInterval(2))
        #expect(still.newKeys == [ConnectionKey.of(all[2].id)])
        let over = tracker.advance(to: ConnectionList(all), now: t0.addingTimeInterval(1 + MonitorSnapshotTracker.newRetention + 0.1))
        #expect(over.newKeys.isEmpty)
    }

    @Test func resetForgetsGhostsAndMarks() {
        var tracker = MonitorSnapshotTracker()
        let all = flows(2)
        _ = tracker.advance(to: ConnectionList(all), now: t0)
        _ = tracker.advance(to: ConnectionList([all[0]]), now: t0.addingTimeInterval(1))
        tracker.reset()
        let r = tracker.advance(to: ConnectionList([all[0]]), now: t0.addingTimeInterval(2))
        #expect(r.gone.isEmpty && r.newKeys.isEmpty)
    }

    @Test func unchangedRowsAreReusedAndOnlyTheChangedOneIsBuilt() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        model.monitorRange = .h24
        let all = flows(300)
        for c in all { model.flows[c.id] = c }
        model.rebuildConnections()
        let vm = MonitorViewModel()
        vm.start(model: model)
        defer { vm.stop() }
        #expect(vm.lastBuiltRows == 300 && vm.lastReusedRows == 0)

        vm.refresh()
        #expect(vm.lastBuiltRows == 0 && vm.lastReusedRows == 300)
        let before = Dictionary(uniqueKeysWithValues: vm.connectionRows.map { ($0.id, $0.sent) })

        var touched = all[7]; touched.bytesSent += 1_000
        model.flows[touched.id] = touched
        model.rebuildConnections()
        vm.refresh()
        #expect(vm.lastBuiltRows == 1 && vm.lastReusedRows == 299)
        #expect(vm.rowsByID[touched.id]?.sent == before[touched.id]! + 1_000)
    }

    @Test func aRowThatLeavesStaysGreyedAndListed() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        model.monitorRange = .h24
        let all = flows(5)
        for c in all { model.flows[c.id] = c }
        model.rebuildConnections()
        let vm = MonitorViewModel()
        vm.start(model: model)
        defer { vm.stop() }
        model.flows[all[0].id] = nil
        model.rebuildConnections()
        vm.refresh()
        let ghost = try #require(vm.rowsByID[all[0].id])
        #expect(ghost.isGone && vm.connectionRows.count == 5)
        #expect(vm.connectionRows.filter(\.isGone).count == 1)
    }
}
