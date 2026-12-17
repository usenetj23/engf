import Foundation
import Testing
@testable import ENGFCore

@Suite("Traffic ledger against the one in Swift") struct LedgerReferenceTests {
    private typealias Cell = TrafficLedger.Cell

    private struct Pair {
        var new = TrafficLedger(), old = ReferenceTrafficLedger()
    }

    private static let zones = ["UTC", "Europe/Warsaw", "Asia/Kolkata", "America/St_Johns", "Pacific/Apia"]
    private static let apps = ["com.b", "com.a", "/usr/bin/curl", "com.same", "/opt/caf\u{E9}", "/opt/cafe\u{301}", "com.never"].enumerated().map { i, id in
        AppIdentity(name: ["B", "a", "curl", "a", "Café", "Café", "Never"][i], path: "/x/\(i)", signing: CodeSigning(kind: .unsigned), id: id)
    }

    private func sorted(_ rows: [TrafficLedger.Row]) -> [TrafficLedger.Row] {
        rows.sorted { ($0.resolution.rawValue, $0.bucketStart, $0.appID) < ($1.resolution.rawValue, $1.bucketStart, $1.appID) }
    }

    private func settled(_ apps: [AppTraffic]) -> [AppTraffic] {
        apps.sorted { $0.total != $1.total ? $0.total > $1.total : ($0.app.name, $0.id) < ($1.app.name, $1.id) }
    }

    @Test(arguments: 1...12) func countsTheSame(seed: UInt64) throws {
        var random = SplitMix64(seed: seed)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: Self.zones[Int(seed) % Self.zones.count]))
        var now = Date(timeIntervalSince1970: 1_774_740_000 + Double(random.nextInt(below: 86_400 * 40)) + 0.25)
        let isHuge = seed % 3 == 0
        var both = Pair()
        for step in 0..<900 {
            let age = [60, 3_600, 3 * 86_400, 70 * 86_400, 400 * 86_400][random.nextInt(below: 5)]
            let at = now.addingTimeInterval(-Double(random.nextInt(below: age)) - 0.5)
            let app = Self.apps[random.nextInt(below: 6)]
            let bytes = { (r: inout SplitMix64) -> UInt64 in [0, UInt64(r.nextInt(below: 5_000)), UInt64(r.nextInt(below: 1 << 40)), isHuge ? .max - 5 : 1][r.nextInt(below: 4)] }
            let cell = Cell(bytesIn: bytes(&random), bytesOut: bytes(&random) / 4, connections: random.nextInt(below: 3), denied: random.nextInt(below: 2))
            let res = TrafficResolution.allCases[random.nextInt(below: 4)], start = TrafficLedger.bucketStart(at, res, calendar: calendar)
            switch random.nextInt(below: 60) {
            case 0:
                both.new.load(rows: [.init(resolution: res, bucketStart: start, appID: app.id, cell: cell)])
                both.old.load(rows: [.init(resolution: res, bucketStart: start, appID: app.id, cell: cell)])
            case 1...9:
                let isChange = random.nextInt(below: 2) == 0
                both.new.add(cell, res: res, start: start, appID: app.id, markDirty: isChange)
                both.old.add(cell, res: res, start: start, appID: app.id, markDirty: isChange)
            case 10:
                #expect(both.new.rollUp(now: now, calendar: calendar) == both.old.rollUp(now: now, calendar: calendar))
            case 11:
                let retention = TrafficRetention(historyDays: 30)
                #expect(both.new.prune(now: now, retention: retention) == both.old.prune(now: now, retention: retention))
            case 12:
                now.addTimeInterval(Double(random.nextInt(below: 90_000)))
            case 13:
                #expect(both.new.hasDirtyRows == both.old.hasDirtyRows)
                #expect(sorted(both.new.takeDirty()) == sorted(both.old.takeDirty()))
                #expect(!both.new.hasDirtyRows)
            case 14 where step > 700 && seed == 3:
                both.new.removeAll(); both.old.removeAll()
            default:
                both.new.record(app: app, at: at, bytesIn: cell.bytesIn, bytesOut: cell.bytesOut, connections: cell.connections, denied: cell.denied, calendar: calendar)
                both.old.record(app: app, at: at, bytesIn: cell.bytesIn, bytesOut: cell.bytesOut, connections: cell.connections, denied: cell.denied, calendar: calendar)
            }
            if step % 150 == 149 { compare(both, isHuge: isHuge, now: now, calendar: calendar, random: &random) }
        }
        let names = { (apps: [AppIdentity]) in Set(apps.map(\.id)) }
        #expect(names(both.new.takeChangedApps()) == names(both.old.takeChangedApps()))
    }

    private func compare(_ both: Pair, isHuge: Bool, now: Date, calendar: Calendar, random: inout SplitMix64) {
        let (new, old) = (both.new, both.old)
        #expect(sorted(new.allRows) == sorted(old.allRows))
        for row in old.allRows.prefix(200) {
            #expect(new.cell(row.resolution, start: row.bucketStart, appID: row.appID) == row.cell)
            #expect(Set(new.bucketApps(row.resolution, start: row.bucketStart)) == Set(old.bucketApps(row.resolution, start: row.bucketStart)))
        }
        #expect(new.cell(.day, start: 1, appID: "com.b") == Cell() && new.bucketApps(.day, start: 1).isEmpty)
        for range in TrafficRange.allCases {
            for app in [nil, "com.a", "/opt/cafe\u{301}", "com.never", "com.unknown"] {
                #expect(new.series(range, appID: app, now: now, calendar: calendar) == old.series(range, appID: app, now: now, calendar: calendar))
            }
            #expect(new.totals(range, now: now, calendar: calendar) == old.totals(range, now: now, calendar: calendar))
            if isHuge { continue }
            #expect(settled(new.topApps(range, limit: 50, now: now, calendar: calendar)) == settled(old.topApps(range, limit: 50, now: now, calendar: calendar)))
            #expect(new.topApps(range, limit: 2, now: now, calendar: calendar).map(\.total) == old.topApps(range, limit: 2, now: now, calendar: calendar).map(\.total))
        }
        let from = now.addingTimeInterval(-Double(random.nextInt(below: 4_000)))
        if !isHuge { #expect(settled(new.topApps(between: now, and: from, calendar: calendar)) == settled(old.topApps(between: now, and: from, calendar: calendar))) }
        for period in StatisticsPeriod.allCases {
            let a = new.statistics(period, now: now, calendar: calendar), b = old.statistics(period, now: now, calendar: calendar)
            #expect(a.samples == b.samples && a.totals == b.totals && Set(a.apps) == Set(b.apps) && a.apps.map(\.total) == b.apps.map(\.total))
        }
        for res in TrafficResolution.allCases {
            let last = TrafficLedger.bucketStart(now, res, calendar: calendar), width = res.rawValue * (1 + random.nextInt(below: 4))
            for count in [0, 1, 2, 30] {
                let edges = (0..<count).map { Date(timeIntervalSince1970: Double(last + ($0 - count + 2) * width)) }
                let groups = ["com.a": 7, "com.b": -3, "/usr/bin/curl": 7, "/opt/caf\u{E9}": 900]
                #expect(new.columns(res, edges: edges) == old.columns(res, edges: edges))
                #expect(new.columns(res, edges: edges) { groups[$0] } == old.columns(res, edges: edges) { groups[$0] })
                #expect(new.columns(res, edges: edges.reversed()) { groups[$0] } == old.columns(res, edges: edges.reversed()) { groups[$0] })
            }
            let interval = DateInterval(start: now.addingTimeInterval(-Double(res.rawValue * 20)), end: now)
            let made = PeriodAggregate.make(interval: interval, resolution: res, ledger: new, connections: [], showLocations: true)
            let sums = old.sums(res, from: Int(interval.start.timeIntervalSince1970), to: Int(now.timeIntervalSince1970))
            #expect(made.apps.mapValues(\.bytes) == sums.apps.mapValues { $0.bytesIn &+ $0.bytesOut })
            #expect(made.apps.mapValues(\.connections) == sums.apps.mapValues(\.connections))
            #expect(made.totals == TrafficTotals(bytesIn: sums.total.bytesIn, bytesOut: sums.total.bytesOut, connections: sums.total.connections, denied: sums.total.denied))
        }
    }

    @Test func aCopyIsReadWhileRecordingGoesOn() async {
        let now = Date(timeIntervalSince1970: 1_800_000_000), app = Self.apps[0]
        var ledger = TrafficLedger()
        ledger.record(app: app, at: now, bytesIn: 5)
        await withTaskGroup(of: UInt64.self) { group in
            for _ in 0..<20 {
                let copy = ledger, expected = ledger.totals(.h24, now: now).bytesIn
                group.addTask { copy.statistics(.all, now: now).totals.bytesIn &- expected }
                ledger.record(app: app, at: now, bytesIn: 5)
            }
            for await difference in group { #expect(difference == 0) }
        }
        #expect(ledger.totals(.h24, now: now).bytesIn == 105)
    }
}
