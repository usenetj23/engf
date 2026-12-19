import Foundation
import Testing
@testable import ENGFCore

@Suite("Traffic of single connections") struct FlowTrafficTests {
    private let noon = Date(timeIntervalSince1970: 1_800_000_000)

    private func edges(_ res: TrafficResolution, columns: Int) -> [Date] {
        let last = TrafficLedger.bucketStart(noon, res)
        return (0...columns).map { Date(timeIntervalSince1970: Double(last + ($0 - columns + 1) * res.rawValue)) }
    }

    @Test func recordsAtEveryResolutionAndSplits() {
        let flows = FlowTraffic()
        flows.record([("a", 100, 10), ("b", 50, 0), ("zażółć", 7, 0)], at: noon)
        flows.record([("a", 1, 0)], at: noon)
        #expect(flows.rowCount == 12)
        for res in TrafficResolution.allCases where res != .day {
            let split = flows.split(res, edges: edges(res, columns: 3), flows: ["a", "b", "zażółć"].map(FlowTraffic.key), members: [4, 9, 9], limit: 1)
            #expect(split.groups.map(\.group) == [4])
            #expect(split.groups[0].series == .init(received: [0, 0, 101], sent: [0, 0, 10]))
            #expect(split.rest == .init(received: [0, 0, 57], sent: [0, 0, 0]))
        }
    }

    @Test func keyIsStable() {
        #expect(FlowTraffic.key("foobar") == 0x8594_4171_f739_67e8)
        #expect(FlowTraffic.key("") == 0xcbf2_9ce4_8422_2325)
    }

    @Test func timesThatAreNoNumberOrOutOfRangeDoNotStop() {
        let at = { (seconds: Double) in FlowTraffic.seconds(Date(timeIntervalSince1970: seconds)) }
        #expect(at(90.7) == 90 && at(-90.7) == -90 && at(.nan) == 0)
        #expect(at(.infinity) == .max && at(-.infinity) == .min && at(1e300) == .max && at(-1e300) == .min)
        let flows = FlowTraffic(), odd = [Date(timeIntervalSince1970: .nan), Date(timeIntervalSince1970: .infinity)]
        #expect(flows.sums(.minute, from: odd[0], to: odd[1], flows: [1]).count == 1)
        #expect(flows.split(.minute, edges: odd, flows: [1], members: [0], limit: 1).rest.received == [0])
    }

    @Test func emptyQueriesAreEmpty() {
        let flows = FlowTraffic()
        let split = flows.split(.minute, edges: [], flows: [], members: [], limit: 3)
        #expect(split.groups.isEmpty && split.rest.isEmpty)
        #expect(flows.split(.minute, edges: edges(.minute, columns: 2), flows: [], members: [], limit: 0).rest.received == [0, 0])
        #expect(flows.takeDirty().isEmpty)
    }

    @Test func survivesTheDatabase() async throws {
        let store = try Store(location: .memory)
        let first = FlowTraffic()
        let high = try #require((0..<100).map { "flow\($0)" }.first { FlowTraffic.key($0) > UInt64(Int64.max) })
        first.record([(high, 5, 6)], at: noon)
        #expect(first.hasDirtyRows)
        try await store.save(flowRows: first.takeDirty())
        #expect(!first.hasDirtyRows)
        first.record([(high, 1, 0)], opened: [high: 3], at: noon)
        try await store.save(flowRows: first.takeDirty())

        let second = FlowTraffic()
        second.load(try await store.flowRows())
        #expect(second.rowCount == 4 && !second.hasDirtyRows)
        #expect(second.split(.hour, edges: edges(.hour, columns: 1), flows: [FlowTraffic.key(high)], members: [0], limit: 1).groups[0].series == .init(received: [6], sent: [6]))

        #expect(second.sums(.hour, from: .distantPast, flows: [FlowTraffic.key(high)]).map(\.opened) == [3])

        try await store.pruneFlowRows(before: FlowTraffic.cutoffs(now: noon.addingTimeInterval(2 * 86_400), days: 30))
        #expect(Set(try await store.flowRows().map(\.resolution)) == [.hour, .day])
        try await store.clearHistory()
        #expect(try await store.flowRows().isEmpty)
    }

    @Test func pruneAndRemove() {
        let flows = FlowTraffic()
        flows.record([("a", 1, 1), ("b", 1, 1)], at: noon)
        flows.prune(before: FlowTraffic.cutoffs(now: noon.addingTimeInterval(7_200), days: 30))
        #expect(flows.rowCount == 6)
        flows.remove(ids: ["a"])
        #expect(flows.rowCount == 3)
        #expect(flows.takeDirty().count == 3)
        flows.removeAll()
        #expect(flows.rowCount == 0)
    }

    @Test func stats() {
        let s = SeriesStats(bytes: [100, 0, 50], seconds: [10, 10, 5])
        #expect((s.min, s.max, s.last, s.mean, s.sum) == (0, 10, 10, 6, 150))
        #expect(SeriesStats(bytes: [], seconds: []).sum == 0)
    }

    @Test func load() {
        guard ProcessInfo.processInfo.environment["ENGF_FLOW_LOAD"] != nil else { return }
        let clock = ContinuousClock()
        let ids = (0..<15_000).map { "com.example.app\($0 % 200)|host\($0).example.com|tcp|outgoing|443" }
        let flows = FlowTraffic()
        var worst = Duration.zero, recording = Duration.zero
        let seconds = 8 * 3_600
        for second in 0..<seconds {
            let now = noon.addingTimeInterval(Double(second))
            let moved = (0..<40).map { (ids[(second / 60 * 7 + $0 * 131) % ids.count], UInt64(1_000 + $0), UInt64(50)) }
            let took = clock.measure { flows.record(moved, at: now) }
            recording += took; worst = max(worst, took)
            if second % 10 == 0 { _ = flows.takeDirty() }
            if second % 300 == 0 { flows.prune(before: FlowTraffic.cutoffs(now: now, days: 30)) }
        }
        let end = noon.addingTimeInterval(Double(seconds))
        let last = TrafficLedger.bucketStart(end, .hour)
        let edges = (0...168).map { Date(timeIntervalSince1970: Double(last + ($0 - 167) * 3_600)) }
        var keys: [UInt64] = []
        let hashing = clock.measure { keys = ids.map(FlowTraffic.key) }
        let members = keys.indices.map { UInt32($0 % 200) }
        let query = clock.measure { for _ in 0..<20 { _ = flows.split(.hour, edges: edges, flows: keys, members: members, limit: 6) } }
        print("LOAD rows=\(flows.rowCount) record mean=\(recording / seconds) worst=\(worst) hash 15000=\(hashing) split=\(query / 20)")
    }
}
