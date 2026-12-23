import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Amounts by period in the Network Monitor") @MainActor struct MonitorPeriodAmountTests {
    private let now = Date()

    private func connection(_ app: String, _ ip: String, daysOld: Double, sent: UInt64, received: UInt64, count: Int) -> Connection {
        let identity = AppIdentity(name: app, bundleID: app, path: "/Applications/\(app).app", signing: .adHoc)
        var c = Connection(app: identity, endpoint: Endpoint(host: nil, ip: ip, port: 443, transport: .tcp), firstSeen: now.addingTimeInterval(-daysOld * 86_400),
                           lastSeen: now, verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Test"))
        (c.bytesSent, c.bytesReceived, c.connectionCount) = (sent, received, count)
        return c
    }

    private func model() throws -> (AppModel, old: Connection, new: Connection) {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.isLoaded = true
        let old = connection("App", "192.0.2.1", daysOld: 10, sent: 9_000, received: 90_000, count: 50)
        let new = connection("App", "192.0.2.2", daysOld: 0, sent: 500, received: 5_000, count: 2)
        for c in [old, new] { m.flows[c.id] = c }
        m.rebuildConnections()
        m.flowTrafficSince = now.addingTimeInterval(-20 * 86_400)
        m.flowCountsSince = m.flowTrafficSince
        m.flowTraffic.record([(old.id, 1_000, 100)], opened: [old.id: 3], at: now.addingTimeInterval(-2 * 3_600))
        m.flowTraffic.record([(old.id, 20_000, 2_000)], opened: [old.id: 4], at: now.addingTimeInterval(-2 * 86_400))
        m.flowTraffic.record([(new.id, 5_000, 500)], opened: [new.id: 2], at: now)
        return (m, old, new)
    }

    private func shown(_ m: AppModel, _ body: (MonitorViewModel) throws -> Void) rethrows {
        let vm = MonitorViewModel()
        vm.start(model: m)
        defer { vm.stop() }
        try body(vm)
    }

    @Test(arguments: [(TrafficRange.h1, UInt64(0), UInt64(0), 1), (.h24, 100, 1_000, 3), (.d7, 2_100, 21_000, 7)])
    func aRowCountsOnlyThePeriod(range: TrafficRange, sent: UInt64, received: UInt64, opened: Int) throws {
        let (m, old, new) = try model()
        m.monitorRange = range
        try shown(m) { vm in
            let row = try #require(vm.rowsByID[old.id])
            #expect(row.sent == sent && row.received == received && row.connections == opened)
            let fresh = try #require(vm.rowsByID[new.id])
            #expect(fresh.sent == 500 && fresh.received == 5_000 && fresh.connections == 2)
            let group = try #require(vm.rowsByID["apps:App"])
            #expect(group.sent == sent + 500 && group.received == received + 5_000)
            let chart = vm.chart.series.flatMap { $0.bytes(.total) }.reduce(0, +)
            #expect(chart == group.sent + group.received, "the chart above shows the same")
        }
    }

    @Test func aPeriodOfThePastCountsOnlyWhatMovedThen() throws {
        let (m, old, new) = try model()
        m.monitorSpan = DateInterval(start: now.addingTimeInterval(-3 * 86_400), end: now.addingTimeInterval(-86_400))
        try shown(m) { vm in
            let row = try #require(vm.rowsByID[old.id])
            #expect(row.sent == 2_000 && row.received == 20_000 && row.connections == 4)
            #expect(vm.rowsByID[new.id] == nil)
        }
    }

    @Test func aChangeOfThePeriodBuildsTheRowAgain() throws {
        let (m, old, _) = try model()
        m.monitorRange = .h24
        shown(m) { vm in
            #expect(vm.rowsByID[old.id]?.sent == 100)
            m.monitorRange = .d7
            vm.refresh()
            #expect(vm.rowsByID[old.id]?.sent == 2_100)
            m.flowTraffic.record([(old.id, 0, 50)], at: now)
            vm.refresh()
            #expect(vm.rowsByID[old.id]?.sent == 2_150)
        }
    }

    @Test(arguments: TrafficRange.allCases) func theChartBeginsWhereTrafficDoes(range: TrafficRange) throws {
        let (m, _, _) = try model()
        let chart = MonitorChartColumns.make(range: range, span: nil, now: Date())
        let start = try #require(m.ledger.series(range).first?.bucketStart)
        #expect(abs(try #require(chart.edges.first).timeIntervalSince(start)) < (range == .m15 ? 60 : 1))
    }

    @Test func aConnectionThatIsNotListedCountsThePeriodToo() throws {
        let (m, old, new) = try model()
        m.monitorRange = .h24
        #expect(m.movedInMonitor(old) == .init(sent: 100, received: 1_000, opened: 3))
        #expect(m.movedInMonitor(new) == nil, "all of it is in the period")
    }

    @Test(arguments: [(TrafficRange.h1, 1), (.h24, 3), (.d7, 7)])
    func trafficCountsTheOpeningsOfThePeriod(range: TrafficRange, opened: Int) throws {
        let (m, old, new) = try model()
        m.monitorRange = range
        let list = m.connectionsSince(now.addingTimeInterval(-range.duration))
        let sum = try #require(m.sums(of: list, in: range).by(.all).first)
        #expect(sum.connections == opened + 2)
        shown(m) { vm in #expect((vm.rowsByID[old.id]?.connections ?? 0) + (vm.rowsByID[new.id]?.connections ?? 0) == sum.connections) }
        m.flowCountsSince = now
        #expect(m.sums(of: list, in: range).by(.all).first?.connections == 52)
    }

    @Test func withoutAHistoryTheWholeConnectionCounts() throws {
        let (m, old, _) = try model()
        m.flowTrafficSince = nil
        m.monitorRange = .h24
        shown(m) { vm in #expect(vm.rowsByID[old.id]?.sent == 9_000 && vm.rowsByID[old.id]?.connections == 50) }
    }
}
