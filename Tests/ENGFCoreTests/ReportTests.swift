import Foundation
import Testing
@testable import ENGFCore

@Suite("Changes and reports") struct ReportTests {
    private var calendar: Calendar { var c = Calendar(identifier: .gregorian); c.timeZone = TimeZone(identifier: "UTC")!; return c }
    private let now = Date(timeIntervalSince1970: 1_800_000_000 + 12 * 3600)
    private let day: TimeInterval = 86_400
    private func app(_ name: String) -> AppIdentity {
        AppIdentity(name: name, bundleID: "com.example.\(name)", path: "/Applications/\(name).app", signing: CodeSigning(kind: .unsigned))
    }
    private func entry(_ id: String, _ bytes: UInt64, _ connections: Int) -> PeriodEntry { PeriodEntry(id: id, name: id, bytes: bytes, connections: connections) }
    private func aggregate(_ apps: [PeriodEntry]) -> PeriodAggregate {
        PeriodAggregate(interval: DateInterval(start: now, duration: 1), totals: TrafficTotals(bytesIn: apps.reduce(0) { $0 + $1.bytes }),
                        apps: Dictionary(uniqueKeysWithValues: apps.map { ($0.id, $0) }))
    }

    @Test func classifiesNewGoneGrewAndShrank() {
        let before = aggregate([entry("a", 100, 10), entry("b", 500, 5), entry("c", 300, 3), entry("same", 10, 1)])
        let current = aggregate([entry("a", 250, 12), entry("b", 100, 9), entry("d", 40, 2), entry("same", 10, 1)])
        let cmp = PeriodComparison.compare(current: current, previous: before)
        #expect(cmp.hasPrevious)
        #expect(cmp.apps.new.map(\.id) == ["d"])
        #expect(cmp.apps.gone.map(\.id) == ["c"])
        #expect(cmp.apps.grew.map(\.id) == ["a"])
        #expect(cmp.apps.shrank.map(\.id) == ["b"])
        #expect(cmp.apps.list(.unchanged).map(\.id) == ["same"])
    }

    @Test func deltasAndPercentages() {
        let cmp = PeriodComparison.compare(current: aggregate([entry("a", 250, 12), entry("n", 5, 1)]), previous: aggregate([entry("a", 100, 10)]))
        let a = cmp.apps.changes.first { $0.id == "a" }!
        #expect(a.bytesDelta == 150 && a.bytesPercent == 150)
        #expect(a.connectionsDelta == 2 && a.connectionsPercent == 20)
        #expect(cmp.apps.changes.first { $0.id == "n" }!.bytesPercent == nil)
    }

    @Test func ordersByTheBiggestChange() {
        let cmp = PeriodComparison.compare(current: aggregate([entry("x", 200, 1), entry("y", 900, 1), entry("z", 100, 1)]),
                                           previous: aggregate([entry("x", 100, 1), entry("y", 100, 1), entry("z", 1000, 1)]))
        #expect(cmp.apps.grew.map(\.id) == ["y", "x"])
        #expect(cmp.apps.shrank.map(\.id) == ["z"])
        #expect(cmp.apps.sorted.first?.id == "z")
    }

    @Test func connectionsDecideWhenBytesTie() {
        let cmp = PeriodComparison.compare(current: aggregate([entry("a", 10, 9)]), previous: aggregate([entry("a", 10, 3)]))
        #expect(cmp.apps.grew.map(\.id) == ["a"])
    }

    @Test func emptyPreviousPeriodHasNothingToCompare() {
        let cmp = PeriodComparison.compare(current: aggregate([entry("a", 1, 1)]), previous: aggregate([]))
        #expect(!cmp.hasPrevious)
        #expect(cmp.apps.new.count == 1)
    }

    @Test func windowsAreAdjacentAndEqualInLength() {
        for period in ComparisonPeriod.allCases {
            let w = period.windows(now: now, calendar: calendar)
            #expect(w.previous.end == w.current.start)
            #expect(w.previous.duration == w.current.duration)
            #expect(w.current.contains(now))
        }
        #expect(ComparisonPeriod.week.windows(now: now, calendar: calendar).current.duration == 7 * day)
        #expect(ComparisonPeriod.day.windows(now: now, calendar: calendar).resolution == .hour)
    }

    private func fixture() -> (TrafficLedger, [Connection]) {
        var l = TrafficLedger()
        let one = app("one"), two = app("two"), three = app("three")
        l.record(app: one, at: now, bytesIn: 900, bytesOut: 100, connections: 10, denied: 2, calendar: calendar)
        l.record(app: two, at: now.addingTimeInterval(-2 * day), bytesIn: 50, connections: 3, calendar: calendar)
        l.record(app: one, at: now.addingTimeInterval(-9 * day), bytesIn: 400, connections: 4, calendar: calendar)
        l.record(app: three, at: now.addingTimeInterval(-10 * day), bytesIn: 70, connections: 2, calendar: calendar)
        let ruleID = UUID()
        let hit = Connection(app: one, endpoint: Endpoint(host: "cdn.example.com", ip: "203.0.113.5", port: 443, transport: .tcp, geo: GeoLocation(country: "Germany", countryCode: "DE", latitude: 0, longitude: 0)),
                             bytesSent: 10, bytesReceived: 990, connectionCount: 8, firstSeen: now.addingTimeInterval(-3600), lastSeen: now,
                             verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "x"))
        let blocked = Connection(app: one, endpoint: Endpoint(host: "ads.example.net", ip: "203.0.113.9", port: 443, transport: .tcp, geo: GeoLocation(country: "France", countryCode: "FR", latitude: 0, longitude: 0)),
                                 connectionCount: 2, firstSeen: now, lastSeen: now, verdict: Verdict(action: .deny, source: .rule(ruleID), reason: "r"))
        let old = Connection(app: three, endpoint: Endpoint(host: "old.example.org", ip: "203.0.113.7", port: 443, transport: .tcp),
                             bytesReceived: 70, connectionCount: 2, firstSeen: now.addingTimeInterval(-10 * day), lastSeen: now.addingTimeInterval(-10 * day),
                             verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "x"))
        return (l, [hit, blocked, old])
    }

    @Test func aggregateReadsLedgerAndConnectionsOfOnePeriod() {
        let (ledger, connections) = fixture()
        let w = ComparisonPeriod.week.windows(now: now, calendar: calendar)
        let current = PeriodAggregate.make(interval: w.current, resolution: w.resolution, ledger: ledger, connections: connections, showLocations: true)
        #expect(current.totals == TrafficTotals(bytesIn: 950, bytesOut: 100, connections: 13, denied: 2))
        #expect(Set(current.apps.keys).count == 2)
        #expect(Set(current.hosts.keys) == ["cdn.example.com", "ads.example.net"])
        #expect(current.countries["DE"]?.bytes == 1000)
        let hidden = PeriodAggregate.make(interval: w.current, resolution: w.resolution, ledger: ledger, connections: connections, showLocations: false)
        #expect(hidden.countries.isEmpty)
    }

    @Test func comparisonOverFixtures() {
        let (ledger, connections) = fixture()
        let cmp = PeriodComparison.make(period: .week, now: now, calendar: calendar, ledger: ledger, connections: connections, showLocations: true)
        #expect(cmp.hasPrevious)
        #expect(cmp.hosts.new.map(\.id).sorted() == ["ads.example.net", "cdn.example.com"])
        #expect(cmp.hosts.gone.map(\.id) == ["old.example.org"])
        #expect(cmp.apps.gone.map(\.name) == ["three"])
        #expect(cmp.apps.grew.map(\.name) == ["one"])
    }

    @Test func reportModelSummarisesThePeriod() {
        let (ledger, connections) = fixture()
        let blockedRule = connections.first { $0.isDenied }!.verdict.matchedRuleID!
        let alerts = [SecurityAlert(kind: .beacon, severity: .warning, message: "m", entity: "a", appNames: [], occurredAt: now),
                      SecurityAlert(kind: .beacon, severity: .warning, message: "m", entity: "b", appNames: [], occurredAt: now),
                      SecurityAlert(kind: .portScan, severity: .info, message: "m", entity: "c", appNames: [], occurredAt: now.addingTimeInterval(-30 * day))]
        let report = ReportModel.build(period: .week, now: now, calendar: calendar, ledger: ledger, connections: connections,
                                       ruleNames: [blockedRule: "Block ads"], alerts: alerts, showLocations: true)
        #expect(report.allowed == 11 && report.blocked == 2)
        #expect(report.topApps.first?.name == "one")
        #expect(report.topHosts.first?.id == "cdn.example.com")
        #expect(report.topCountries.map(\.id) == ["DE", "FR"])
        #expect(report.blockedByRule == [ReportCount(label: "Rule: Block ads", count: 2)])
        #expect(report.findings == [ReportCount(label: SecurityAlertKind.beacon.title, count: 2)])
        #expect(report.comparison.hasPrevious)
    }

    @Test func scheduleIsDueOncePerPeriod() {
        #expect(!ReportSchedule.off.isDue(lastRun: nil, now: now, calendar: calendar))
        #expect(ReportSchedule.daily.isDue(lastRun: nil, now: now, calendar: calendar))
        #expect(!ReportSchedule.daily.isDue(lastRun: now.addingTimeInterval(-3600), now: now, calendar: calendar))
        #expect(ReportSchedule.daily.isDue(lastRun: now.addingTimeInterval(-day), now: now, calendar: calendar))
        #expect(!ReportSchedule.weekly.isDue(lastRun: now.addingTimeInterval(-3 * day), now: now, calendar: calendar))
        #expect(ReportSchedule.weekly.isDue(lastRun: now.addingTimeInterval(-7 * day), now: now, calendar: calendar))
    }

    @Test func paperFollowsTheRegion() {
        #expect(ReportPaper.forLocale(Locale(identifier: "en_US")) == .letter)
        #expect(ReportPaper.forLocale(Locale(identifier: "pl_PL")) == .a4)
    }

    @Test func settingsRoundTrip() throws {
        var s = AppSettings()
        s.reportSchedule = .weekly; s.reportLastRun = now; s.reportFolderBookmark = Data([1, 2, 3])
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(s))
        #expect(back.reportSchedule == .weekly && back.reportLastRun == now && back.reportFolderBookmark == Data([1, 2, 3]))
        #expect(try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8)).reportSchedule == .off)
    }
}
