import Foundation
import Testing
@testable import ENGFCore

@Suite("Traffic statistics") struct TrafficStatisticsTests {
    private var calendar: Calendar { var c = Calendar(identifier: .gregorian); c.timeZone = TimeZone(identifier: "UTC")!; return c }
    private let now = Date(timeIntervalSince1970: 1_800_000_000 + 12 * 3600)
    private let app = AppIdentity(name: "One", bundleID: "com.example.one", path: "/Applications/One.app", signing: CodeSigning(kind: .unsigned))
    private let other = AppIdentity(name: "Two", bundleID: "com.example.two", path: "/Applications/Two.app", signing: CodeSigning(kind: .unsigned))

    private func ledger() -> TrafficLedger {
        var l = TrafficLedger()
        let day: TimeInterval = 86_400
        l.record(app: app, at: now, bytesIn: 100, bytesOut: 10, connections: 2, denied: 1, calendar: calendar)
        l.record(app: other, at: now.addingTimeInterval(-3600), bytesIn: 5, bytesOut: 50, connections: 1, calendar: calendar)
        l.record(app: app, at: now.addingTimeInterval(-3 * day), bytesIn: 1000, connections: 4, calendar: calendar)
        l.record(app: other, at: now.addingTimeInterval(-20 * day), bytesOut: 7000, connections: 8, denied: 3, calendar: calendar)
        l.record(app: other, at: now.addingTimeInterval(-200 * day), bytesOut: 1, connections: 1, calendar: calendar)
        return l
    }

    @Test func todayCountsOnlyTodaysHours() {
        let s = ledger().statistics(.today, now: now, calendar: calendar)
        #expect(s.totals == TrafficTotals(bytesIn: 105, bytesOut: 60, connections: 3, denied: 1))
        #expect(s.samples.count == 2)
        #expect(s.apps.map(\.app.id) == [app.id, other.id])
    }

    @Test func todayKeepsTheFirstHourInAHalfHourTimeZone() {
        var india = Calendar(identifier: .gregorian)
        india.timeZone = TimeZone(identifier: "Asia/Kolkata")!
        let midnight = india.startOfDay(for: now)
        var l = TrafficLedger()
        l.record(app: app, at: midnight.addingTimeInterval(600), bytesIn: 42, calendar: india)
        #expect(l.statistics(.today, now: now, calendar: india).totals.bytesIn == 42)
    }

    @Test func eachPeriodReachesFurtherBack() {
        let l = ledger()
        #expect(l.statistics(.week, now: now, calendar: calendar).totals.bytesIn == 1105)
        #expect(l.statistics(.week, now: now, calendar: calendar).samples.count == 7)
        let month = l.statistics(.month, now: now, calendar: calendar)
        #expect(month.samples.count == 30 && month.totals.bytesOut == 7060 && month.totals.denied == 4)
        let all = l.statistics(.all, now: now, calendar: calendar)
        #expect(all.totals.bytesOut == 7061 && all.totals.connections == 16)
    }

    @Test func applicationRowsSumPerAppAndSortByVolume() throws {
        let month = ledger().statistics(.month, now: now, calendar: calendar)
        #expect(month.apps.map(\.app.id) == [other.id, app.id])
        let two = try #require(month.apps.first)
        #expect(two.bytesOut == 7050 && two.bytesIn == 5 && two.connections == 9 && two.denied == 3)
    }

    @Test func anEmptyLedgerHasNothing() {
        let s = TrafficLedger().statistics(.all, now: now, calendar: calendar)
        #expect(s.samples.isEmpty && s.apps.isEmpty && s.totals == TrafficTotals())
    }
}
