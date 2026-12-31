import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("What was refused then") struct RefusedThenTests {
    private static let program = AppIdentity(name: "Mail", bundleID: "com.example.mail", path: "/Applications/Mail.app/Contents/MacOS/Mail", signing: .apple)
    private static let host = "pixel.example"

    private func flow(_ action: RuleAction, count: Int = 1, moved: UInt64 = 0, ago: TimeInterval = 5) -> Connection {
        T.flow(Self.program, host: Self.host, ip: "198.51.100.1", action: action, count: count, sent: moved, recv: moved, ago: ago)
    }

    private func model(_ flows: [Connection]) -> AppModel {
        let m = AppModel(store: AppModel.memoryStore(), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.status = .active
        prepare(m)
        for flow in flows { m.handle(.opened(flow)) }
        m.refreshConnections()
        return m
    }

    private func prepare(_ m: AppModel) { m.trackerCatalog = TrackerReportTests.catalog }

    private func decide(_ action: RuleAction, in m: AppModel) async throws {
        m.addRule(Rule(action: action, condition: RuleCondition(app: .app(Self.program.ref()), server: .host(Self.host)), groupID: try #require(m.defaultGroup).id, isPriority: true))
        await m.settleVerdicts()
        m.refreshConnections()
        #expect(m.connections.first?.isDenied == (action == .deny), "the list shows what the rules decide now")
    }

    private func attempts(_ m: AppModel) throws -> [String: Int] {
        let app = try #require(m.applications().first { $0.app.id == Self.program.id })
        let sums = m.sums(of: m.narrowedList(.h24, by: m.narrowing(search: "")), in: .h24)
        let narrowed = AppModel.trafficReport(from: sums, range: .h24, appID: nil, showLocations: true)
        let watched = m.newAppReport(NewAppWatch(app: Self.program, started: Date().addingTimeInterval(-3_600), days: 1))
        let audit = AuditEngine.evaluate(alerts: [], connections: Array(m.connections), posture: AuditPosture(status: .active, mode: .alert, incomingDefault: .deny, enabledBlocklists: 0, settingsLocked: false))
        return [
            "Applications": app.deniedCount,
            "Trackers": m.trackerReport(range: .all).apps.first?.blocked ?? -1,
            "Map": MapAggregate.make(from: sums).stat(for: "US")?.denied ?? -1,
            "Traffic, filtered": narrowed.totals.denied,
            "Traffic, countries": narrowed.countries.first?.denied ?? -1,
            "Report, blocked by rule": m.makeReport(period: .day).blockedByRule.reduce(0) { $0 + $1.count },
            "New application": watched.servers.reduce(0) { $0 + $1.deniedCount },
            "Security audit": audit.blockedAttempts,
        ]
    }

    private func expect(_ refused: Int, of total: Int, in m: AppModel) throws {
        for (place, count) in try attempts(m) { #expect(count == refused, "\(place)") }
        let destination = try #require(m.trafficReport(range: .h24).topDestinations.first)
        #expect(destination.denied == (refused > 0) && destination.connections == total)
        #expect(m.applications().first?.totalConnections == total)
        #expect(m.deniedCount(last: 300) == (refused > 0 ? 1 : 0))
        #expect(m.recentlyBlocked().count == (refused > 0 ? 1 : 0))
    }

    @Test func aNewDenyBlocksNothingInThePast() async throws {
        let m = model([flow(.allow, count: 7, moved: 100)])
        try expect(0, of: 7, in: m)
        try await decide(.deny, in: m)
        try expect(0, of: 7, in: m)
        let c = try #require(m.connections.first)
        #expect(m.connectionFacts(c).contains("Verdict at the time: allowed"))
        #expect(m.recentlyDenied().isEmpty)
    }

    @Test func aNewAllowDoesNotUndoWhatWasRefused() async throws {
        let m = model([flow(.deny, count: 7)])
        try expect(7, of: 7, in: m)
        try await decide(.allow, in: m)
        try expect(7, of: 7, in: m)
        let c = try #require(m.connections.first)
        #expect(m.connectionFacts(c).contains("Verdict at the time: blocked by eNGF"))
        #expect(c.lastRefusal?.verdict?.source == .modeDefault(.alert))
        #expect(m.recentlyDenied().map(\.isDenied) == [false])
    }

    @Test(arguments: [RuleAction.allow, .deny]) func oneRowHoldsBoth(_ next: RuleAction) async throws {
        let m = model([flow(.allow, count: 4, moved: 100), flow(.deny, count: 2), flow(.allow, count: 1), flow(.deny, count: 1)])
        #expect(m.connections.count == 1)
        try expect(3, of: 8, in: m)
        try await decide(next, in: m)
        try expect(3, of: 8, in: m)
        m.handle(.opened(flow(next)))
        m.refreshConnections()
        try expect(next == .deny ? 4 : 3, of: 9, in: m)
    }

    @Test func aRestartKeepsTheCounts() async throws {
        let m = model([flow(.allow, count: 4, moved: 100), flow(.deny, count: 2)])
        try await decide(.allow, in: m)
        m.flushDirtyState(counters: true)
        await m.flushPersistence()
        let next = AppModel(store: m.store, evaluator: CachedRuleEvaluator())
        await next.load()
        prepare(next)
        next.refreshConnections()
        try expect(2, of: 6, in: next)
        #expect(next.connections.first?.refusals == m.connections.first?.refusals)
    }

    @Test func monitoringOnlyRefusesNothing() async throws {
        let m = model([])
        m.status = .monitoringOnly
        var seen = flow(.allow, count: 3, moved: 100)
        seen.verdict = Verdict(action: .allow, source: .filterDisabled, reason: "test")
        m.handle(.opened(seen))
        m.refreshConnections()
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any), groupID: try #require(m.defaultGroup).id, isPriority: true))
        await m.settleVerdicts()
        m.refreshConnections()
        try expect(0, of: 3, in: m)
    }

    @Test func olderRecordsSayOnlyWhatIsKnown() {
        var old = flow(.deny, count: 5)
        #expect(old.refusals == nil && old.attemptsRefused == 5 && !old.isRefusedAtLeast)
        old.bytesSent = 1
        #expect(old.attemptsRefused == 1 && old.isRefusedAtLeast)
        old.addAttempts(of: flow(.deny, count: 2))
        #expect(old.attemptsRefused == 3 && old.isRefusedAtLeast && old.connectionCount == 7)
        var restated = flow(.deny)
        restated.verdict.action = .allow
        #expect(restated.attemptsRefused == 1 && restated.lastRefusal?.verdict == nil && restated.lastRefusal != nil)
        var through = flow(.allow, count: 5)
        through.verdict.action = .deny
        #expect(through.attemptsRefused == 0 && through.lastRefusal == nil)
    }

    @Test func theTimeIsThatOfTheRefusal() throws {
        let m = model([flow(.allow, count: 1, moved: 100, ago: 9_000), flow(.deny, ago: 7_200)])
        let id = try #require(m.connections.first).id
        m.handle(ConnectionEvent.traffic(id: id, bytesSent: 1, bytesReceived: 1, at: Date()))
        m.refreshConnections()
        #expect(m.recentlyBlocked().isEmpty && m.deniedCount(last: 300) == 0)
        #expect(m.recentlyBlocked(within: 9_000).count == 1)
    }

    @Test func theLastRefusedComesFirst() throws {
        let m = model([])
        func refused(_ host: String, ago: TimeInterval) -> Connection { T.flow(Self.program, host: host, ip: "198.51.100.7", action: .deny, ago: ago) }
        for (host, ago) in [("a.example", 900.0), ("b.example", 600), ("c.example", 300)] { m.handle(.opened(refused(host, ago: ago))) }
        m.handle(.opened(T.flow(Self.program, host: "a.example", ip: "198.51.100.7", action: .allow, ago: 1)))
        m.refreshConnections()
        #expect(m.connections.first?.endpoint.host == "a.example")
        #expect(m.recentlyDenied(limit: 2).map(\.endpoint.host) == ["c.example", "b.example"])
        #expect(m.recentlyDenied().map(\.endpoint.host) == ["c.example", "b.example", "a.example"])
    }

    @Test func aReportHasOnlyTheRefusalsOfItsPeriod() async throws {
        let m = model([]), now = Date()
        m.flowCountsSince = now.addingTimeInterval(-40 * 86_400)
        m.handle(.opened(flow(.deny, count: 500, ago: 20 * 86_400)))
        m.handle(.opened(flow(.deny, ago: 5)))
        m.secondTick(1)
        m.refreshConnections()
        let report = m.makeReport(period: .day)
        #expect(m.connections.first?.attemptsRefused == 501)
        #expect(report.blocked == 1 && report.blockedByRule.map(\.count) == [1])
        #expect(m.makeReport(period: .month).blockedByRule.map(\.count) == [501])
        m.handle(.opened(flow(.allow, count: 3, moved: 10, ago: 2)))
        m.secondTick(1)
        m.refreshConnections()
        #expect(m.makeReport(period: .day).blockedByRule.map(\.count) == [1])
        m.flushDirtyState(counters: true)
        await m.flushPersistence()
        let next = AppModel(store: m.store, evaluator: CachedRuleEvaluator())
        await next.load()
        next.flowCountsSince = m.flowCountsSince
        next.refreshConnections()
        #expect(next.makeReport(period: .day).blockedByRule.map(\.count) == [1])
        #expect(next.makeReport(period: .month).blockedByRule.map(\.count) == [501])
    }

    @Test func eachRefuserHasItsOwn() async throws {
        let m = model([])
        let group = try #require(m.defaultGroup)
        let rule = try #require(m.addRule(Rule(name: "No Pixels", action: .deny, condition: RuleCondition(app: .any, server: .host(Self.host)), groupID: group.id)))
        var byRule = flow(.deny, count: 100), byLockdown = flow(.deny)
        byRule.verdict = Verdict(action: .deny, source: .rule(rule.id), reason: "test")
        byLockdown.verdict = Verdict(action: .deny, source: .lockdown, reason: "test")
        m.handle(.opened(byRule))
        m.handle(.opened(flow(.allow, count: 2, moved: 10)))
        m.handle(.opened(byLockdown))
        m.refreshConnections()
        let found = m.makeReport(period: .day).blockedByRule
        #expect(found.map(\.count) == [100, 1] && found.last?.label == "Lockdown", "\(found)")
        m.flushDirtyState(counters: true)
        await m.flushPersistence()
        let next = AppModel(store: m.store, evaluator: CachedRuleEvaluator())
        await next.load()
        next.refreshConnections()
        #expect(next.makeReport(period: .day).blockedByRule == found)
    }

    @Test func manyRefusersInTurnStayBounded() {
        let sources: [Verdict.Source] = [.lockdown, .callMode, .weakTls, .dataLimit, .bytePattern, .protocolMismatch, .vpnKillSwitch]
        var c = flow(.deny)
        c.startCountingRefusals()
        for source in sources + sources {
            var next = flow(.deny, count: 2)
            next.verdict = Verdict(action: .deny, source: source, reason: "test")
            c.addAttempts(of: next)
            c.verdict = next.verdict
        }
        #expect(c.attemptsRefused == 29 && c.refusals?.earlier.count == 4)
        let refusers = c.refusers(ofNewest: 29)
        #expect(refusers.map(\.count) == [21, 2, 2, 2, 2] && refusers.first?.verdict == nil && refusers.last?.verdict?.source == .vpnKillSwitch)
        #expect(c.refusers(ofNewest: 3).map(\.count) == [1, 2])
    }

    @Test(arguments: [true, false]) func parallelDropsAreCountedEach(_ namesFlow: Bool) throws {
        let m = model([])
        for _ in 0..<6 { m.handle(.opened(flow(.allow, moved: 10))) }
        m.refreshConnections()
        let id = try #require(m.connections.first).id
        let reports = (0..<6).map { _ in
            var report = InspectionReport(connectionID: id, host: Self.host, port: 443, weakTls: "TLS 1.0", droppedForWeakTls: true)
            report.flow = namesFlow ? UUID() : nil
            return report
        }
        for report in reports { m.noteInspection(report) }
        m.noteInspection(reports[0])
        let c = try #require(m.flows[id])
        #expect(c.attemptsRefused == (namesFlow ? 6 : 1) && c.isRefusedAtLeast == !namesFlow)
        #expect(InspectedConnectionsCard.refused(c) == (namesFlow ? "6 denied" : "At least 1 denied"))
        m.refreshConnections()
        #expect(m.makeReport(period: .day).blocked == c.attemptsRefused)
    }

    @Test func whatIsNotKnownOfBeforeIsAtLeast() {
        func since(_ total: Int, refused: Int, before: Int) -> (Int, Bool) {
            var c = flow(.allow, count: total)
            c.startCountingRefusals()
            c.refusals?.count = refused
            c.leaveOut(attempts: before, refused: nil)
            return (c.attemptsRefused, c.isRefusedAtLeast)
        }
        #expect(since(10, refused: 6, before: 4) == (2, true))
        #expect(since(7, refused: 7, before: 4) == (3, false), "all were refused")
        #expect(since(7, refused: 0, before: 4) == (0, false))
    }

    @Test func theReportNamesWhatRefused() async throws {
        let m = model([])
        let group = try #require(m.defaultGroup)
        let rule = try #require(m.addRule(Rule(name: "No Pixels", action: .deny, condition: RuleCondition(app: .any, server: .host(Self.host)), groupID: group.id)))
        var refused = flow(.deny, count: 2)
        refused.verdict = Verdict(action: .deny, source: .rule(rule.id), reason: "test")
        m.handle(.opened(refused))
        m.refreshConnections()
        let before = m.makeReport(period: .day).blockedByRule
        #expect(before.map(\.count) == [2])
        try await decide(.allow, in: m)
        #expect(m.makeReport(period: .day).blockedByRule == before)
    }
}
