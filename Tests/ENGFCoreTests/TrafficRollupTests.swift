import Foundation
import Testing
@testable import ENGFCore

struct TrafficRollupTests {
    private var calendar: Calendar { var c = Calendar(identifier: .gregorian); c.timeZone = TimeZone(identifier: "UTC")!; return c }
    private let now = Date(timeIntervalSince1970: 1_800_000_000 + 1_800)

    private func cell(_ l: TrafficLedger, _ res: TrafficResolution, _ at: Date, _ app: AppIdentity = Fx.slack) -> TrafficLedger.Cell {
        l.cell(res, start: TrafficLedger.bucketStart(at, res, calendar: calendar), appID: app.id)
    }

    private func minutesOnly(at base: Date, count: Int, app: AppIdentity = Fx.slack) -> TrafficLedger {
        var l = TrafficLedger()
        l.registerApp(app)
        for i in 0..<count {
            let start = TrafficLedger.bucketStart(base, .minute, calendar: calendar) + i * 60
            l.add(.init(bytesIn: 10, bytesOut: 5, connections: 1, denied: 0), res: .minute, start: start, appID: app.id, markDirty: false)
        }
        return l
    }

    @Test(arguments: [("America/New_York", "Europe/London"), ("Asia/Tokyo", "Europe/London"), ("Europe/London", "Asia/Kolkata"),
                      ("Europe/London", "America/New_York"), ("Europe/Berlin", "America/Los_Angeles")])
    func daysKeepTheirTrafficAfterAJourney(from: String, to: String) throws {
        func zone(_ name: String) throws -> Calendar { var c = Calendar(identifier: .gregorian); c.timeZone = try #require(TimeZone(identifier: name)); return c }
        let home = try zone(from), away = try zone(to)
        var ledger = TrafficLedger()
        ledger.registerApp(Fx.slack)
        for day in 1...5 {
            let start = TrafficLedger.bucketStart(now.addingTimeInterval(Double(-day) * 86_400), .day, calendar: home)
            ledger.add(.init(bytesIn: 1_000_000, bytesOut: 0, connections: 1, denied: 0), res: .day, start: start, appID: Fx.slack.id, markDirty: false)
        }
        for range in [TrafficRange.d7, .d30] {
            let days = ledger.series(range, now: now, calendar: away)
            #expect(days.count == (range == .d7 ? 7 : 30))
            #expect(days.reduce(0) { $0 + $1.bytesIn } == 5_000_000)
        }
    }

    @Test(arguments: [("America/New_York", "Europe/London"), ("Europe/London", "America/New_York"), ("America/Los_Angeles", "Europe/Berlin"),
                      ("Europe/London", "Europe/London")])
    func daysKeepTheirDateAfterAJourney(from: String, to: String) throws {
        func zone(_ name: String) throws -> Calendar { var c = Calendar(identifier: .gregorian); c.timeZone = try #require(TimeZone(identifier: name)); return c }
        let home = try zone(from), away = try zone(to)
        let last = try #require(home.date(from: DateComponents(year: 2026, month: 11, day: 10, hour: 12)))
        let evening = try #require(away.date(from: DateComponents(year: 2026, month: 11, day: 10, hour: 23)))
        var ledger = TrafficLedger()
        ledger.registerApp(Fx.slack)
        for day in 0..<40 {
            let date = try #require(home.date(byAdding: .day, value: -day, to: last))
            ledger.add(.init(bytesIn: UInt64(day + 1), bytesOut: 0, connections: 1, denied: 0), res: .day,
                       start: TrafficLedger.bucketStart(date, .day, calendar: home), appID: Fx.slack.id, markDirty: false)
        }
        for (range, days) in [(TrafficRange.d7, 7), (.d30, 30)] {
            let expected = (1...days).reversed().map(UInt64.init)
            #expect(ledger.series(range, now: evening, calendar: away).map(\.bytesIn) == expected)
            #expect(ledger.topApps(range, now: evening, calendar: away).first?.bytesIn == expected.reduce(0, +))
        }
    }

    @Test func aDayBegunFurtherEastCountsToday() throws {
        var home = Calendar(identifier: .gregorian), away = home
        home.timeZone = try #require(TimeZone(identifier: "Europe/London"))
        away.timeZone = try #require(TimeZone(identifier: "America/New_York"))
        let night = try #require(home.date(from: DateComponents(year: 2026, month: 11, day: 11, hour: 1)))
        var ledger = TrafficLedger()
        ledger.registerApp(Fx.slack)
        ledger.add(.init(bytesIn: 7, bytesOut: 0, connections: 1, denied: 0), res: .day,
                   start: TrafficLedger.bucketStart(night, .day, calendar: home), appID: Fx.slack.id, markDirty: false)
        #expect(ledger.series(.d7, now: night, calendar: away).last?.bytesIn == 7)
    }

    @Test func aPeriodThatEndedHoldsNothingSince() {
        var ledger = TrafficLedger()
        ledger.registerApp(Fx.slack)
        for day in 0..<14 {
            let start = TrafficLedger.bucketStart(now.addingTimeInterval(Double(-day) * 86_400), .day, calendar: calendar)
            ledger.add(.init(bytesIn: 1, bytesOut: 0, connections: 1, denied: 0), res: .day, start: start, appID: Fx.slack.id, markDirty: false)
        }
        #expect(ledger.series(.d7, now: now.addingTimeInterval(-7 * 86_400), calendar: calendar).map(\.bytesIn) == Array(repeating: 1, count: 7))
    }

    @Test func rollUpSumsMinutesIntoCompletedHoursPerApp() {
        let hourAgo = now.addingTimeInterval(-3 * 3600)
        var l = minutesOnly(at: hourAgo, count: 30)
        let other = minutesOnly(at: hourAgo, count: 10, app: Fx.node)
        l.load(rows: other.allRows)
        #expect(l.rollUp(now: now, calendar: calendar) > 0)
        #expect(cell(l, .hour, hourAgo) == .init(bytesIn: 300, bytesOut: 150, connections: 30, denied: 0))
        #expect(cell(l, .hour, hourAgo, Fx.node) == .init(bytesIn: 100, bytesOut: 50, connections: 10, denied: 0))
    }

    @Test func rollUpLeavesTheOpenHourAndDayAlone() {
        var l = minutesOnly(at: now.addingTimeInterval(-60), count: 1)
        l.rollUp(now: now, calendar: calendar)
        #expect(cell(l, .hour, now.addingTimeInterval(-60)) == TrafficLedger.Cell())
        #expect(cell(l, .day, now.addingTimeInterval(-60)) == TrafficLedger.Cell())
    }

    @Test func rollUpIsIdempotent() {
        var l = minutesOnly(at: now.addingTimeInterval(-30 * 3600), count: 90)
        #expect(l.rollUp(now: now, calendar: calendar) > 0)
        _ = l.takeDirty()
        let before = l.allRows.sorted { ($0.resolution.rawValue, $0.bucketStart) < ($1.resolution.rawValue, $1.bucketStart) }
        #expect(l.rollUp(now: now, calendar: calendar) == 0)
        #expect(!l.hasDirtyRows)
        #expect(l.allRows.sorted { ($0.resolution.rawValue, $0.bucketStart) < ($1.resolution.rawValue, $1.bucketStart) } == before)
    }

    @Test func rollUpNeverLowersABucketThatHoldsMore() {
        let at = now.addingTimeInterval(-5 * 3600)
        var l = minutesOnly(at: at, count: 3)
        l.add(.init(bytesIn: 1_000, bytesOut: 0, connections: 0, denied: 0), res: .hour,
              start: TrafficLedger.bucketStart(at, .hour, calendar: calendar), appID: Fx.slack.id, markDirty: false)
        l.rollUp(now: now, calendar: calendar)
        #expect(cell(l, .hour, at).bytesIn == 1_000)
        #expect(cell(l, .hour, at).bytesOut == 15)
    }

    @Test func rollUpBuildsDaysFromHoursAndSurvivesPruningTheFinerOnes() {
        let day = now.addingTimeInterval(-10 * 86_400)
        var l = minutesOnly(at: day, count: 20)
        l.rollUp(now: now, calendar: calendar)
        let expected = cell(l, .day, day)
        #expect(expected.bytesIn == 200 && expected.connections == 20)
        l.prune(now: now)
        #expect(cell(l, .minute, day) == TrafficLedger.Cell())
        #expect(cell(l, .day, day) == expected)
    }

    @Test func retentionFollowsTheBrief() {
        let r = TrafficRetention(historyDays: 90).seconds
        #expect(r[.minute] == 48 * 3600 && r[.hour] == 60.0 * 86_400)
        #expect(r[.day] == 1095.0 * 86_400)
        #expect(TrafficRetention(historyDays: 2000).seconds[.day] == 2000.0 * 86_400)
    }

    @Test func pruneDropsEachResolutionAtItsOwnAge() {
        var l = TrafficLedger()
        let hours = 3600, days = 86_400
        let ages: [(TrafficResolution, Int)] = [(.minute, 49 * hours), (.minute, 47 * hours), (.hour, 61 * days), (.hour, 59 * days)]
        for (res, age) in ages {
            l.add(.init(bytesIn: 1), res: res, start: Int(now.timeIntervalSince1970) - age, appID: "a", markDirty: false)
        }
        l.prune(now: now)
        let kept = l.allRows.map { Int(now.timeIntervalSince1970) - $0.bucketStart }.sorted()
        #expect(kept == [47 * hours, 59 * days])
    }

    @Test func rangesPickTheCoarsestResolutionThatFits() {
        #expect(TrafficRange.m5.resolution == .tenSeconds)
        #expect(TrafficRange.m15.resolution == .minute && TrafficRange.h1.resolution == .minute)
        #expect(TrafficRange.h24.resolution == .hour)
        #expect([TrafficRange.d7, .d30, .m12].allSatisfy { $0.resolution == .day })
        #expect(TrafficResolution.coarsest(fitting: 2 * 86_400) == .hour)
        let kept = TrafficRetention(historyDays: 365).seconds
        for range in TrafficRange.allCases { #expect(kept[range.resolution, default: 0] >= range.duration || range.resolution == .tenSeconds) }
    }

    @Test func oldLayoutStoreRollsUpWithoutLossBeforePruning() async throws {
        let at = now.addingTimeInterval(-3 * 86_400)
        var legacy = minutesOnly(at: at, count: 120)
        let store = try Store(location: .memory)
        try await store.save(trafficRows: legacy.allRows)
        let snap = try await store.loadSnapshot()
        #expect(snap.trafficRows.count == 120 && snap.trafficRows.allSatisfy { $0.resolution == .minute })

        var ledger = TrafficLedger()
        ledger.load(rows: snap.trafficRows)
        ledger.rollUp(now: now, calendar: calendar)
        let rolled = ledger.takeDirty()
        let cutoffs = ledger.prune(now: now)
        try await store.pruneHistory(now: now, connectionRetentionDays: 90, ledgerCutoffs: cutoffs, rolledUp: rolled)

        let after = try await store.loadSnapshot().trafficRows
        #expect(!after.contains { $0.resolution == .minute })
        let dayRows = after.filter { $0.resolution == .day }
        #expect(dayRows.reduce(0) { $0 + $1.cell.bytesIn } == 1_200)
        #expect(after.filter { $0.resolution == .hour }.reduce(0) { $0 + $1.cell.connections } == 120)
        legacy.rollUp(now: now, calendar: calendar)

        var again = TrafficLedger(); again.load(rows: after)
        #expect(again.rollUp(now: now, calendar: calendar) == 0)
        try await store.pruneHistory(now: now, connectionRetentionDays: 90, ledgerCutoffs: again.prune(now: now), rolledUp: [])
        #expect(try await store.loadSnapshot().trafficRows.count == after.count)
    }
}
