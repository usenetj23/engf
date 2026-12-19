import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("What Was Blocked") struct WhatWasBlockedTests {
    static func denied(_ app: AppIdentity, _ host: String, port: UInt16 = 443, ago: TimeInterval = 5, source: Verdict.Source = .modeDefault(.alert)) -> Connection {
        var connection = T.flow(app, host: host, ip: "203.0.113.9", port: port, action: .deny, ago: ago)
        connection.verdict = Verdict(action: .deny, source: source, reason: "test")
        return connection
    }

    @Test func connectionsAreGroupedByAppInTheOrderOfTheirNewest() {
        let list = [Self.denied(T.browser, "a.example"), Self.denied(T.slack, "b.example"), Self.denied(T.browser, "c.example")]
        let groups = BlockedApp.grouping(list)
        #expect(groups.map(\.app.name) == ["Browser", "Slack"])
        #expect(groups.map { $0.connections.map(\.endpoint.displayHost) } == [["a.example", "c.example"], ["b.example"]])
        #expect(groups.map(\.id) == [T.browser.id, T.slack.id])
        #expect(BlockedApp.grouping([]).isEmpty)
    }

    @Test func theHeaderCountsWhatIsListed() {
        #expect(WhatWasBlockedView.countLine(0) == "The last hour")
        #expect(WhatWasBlockedView.countLine(1) == "1 connection in the last hour")
        #expect(WhatWasBlockedView.countLine(12) == "12 connections in the last hour")
    }

    @Test func theListSaysWhyItIsEmpty() {
        let list = [Self.denied(T.browser, "a.example"), Self.denied(T.slack, "b.example")]
        if case .nothingBlocked = BlockedListing(recent: [], filter: BlockedFilter()).content {} else { Issue.record("nothing blocked") }
        let unmatched = BlockedListing(recent: list, filter: BlockedFilter(scope: .all, search: "zzz"))
        #expect(unmatched.hasAny && unmatched.shown.isEmpty)
        if case .noMatch = unmatched.content {} else { Issue.record("no match") }
        let matched = BlockedListing(recent: list, filter: BlockedFilter(scope: .all, search: "a.example"))
        guard case .apps(let apps) = matched.content else { Issue.record("apps"); return }
        #expect(apps.map(\.app.name) == ["Browser"])
    }

    @Test func theNoticesSayWhyTheListIsShort() {
        #expect(BlockedNotices.notices(waiting: 0, alertsOff: false).isEmpty)
        #expect(BlockedNotices.notices(waiting: 2, alertsOff: true) == [.waiting(2), .alertsOff])
        #expect(BlockedNotices.Notice.waiting(1).text == "1 connection is waiting for your decision.")
        #expect(BlockedNotices.Notice.waiting(3).text == "3 connections are waiting for your decision.")
    }

    @Test func aRowSaysWhereAndWhen() {
        let now = Date()
        #expect(BlockedConnectionRow.whereAndWhen(Self.denied(T.slack, "a.example", ago: 0), now: now).hasPrefix("Port 443, TCP, "))
        let older = Self.denied(T.slack, "a.example", ago: 600)
        #expect(BlockedConnectionRow.whereAndWhen(older, now: older.lastSeen.addingTimeInterval(600)).hasSuffix(" ago"))
        let fresh = Self.denied(T.slack, "a.example", ago: 0)
        #expect(BlockedConnectionRow.whereAndWhen(fresh, now: fresh.lastSeen) == "Port 443, TCP, just now")
        let portless = Self.denied(T.slack, "a.example", port: 0, ago: 0)
        #expect(BlockedConnectionRow.whereAndWhen(portless, now: portless.lastSeen) == "TCP, just now")
    }

    @Test func showWhyOpensTheRuleOrTheList() {
        let rule = UUID(), list = UUID()
        #expect(BlockedConnectionRow.cause(of: Verdict(action: .deny, source: .rule(rule), reason: "")) == .rule)
        #expect(BlockedConnectionRow.cause(of: Verdict(action: .deny, source: .blocklist(id: list, entry: "x"), reason: "")) == .blocklist)
        #expect(BlockedConnectionRow.cause(of: Verdict(action: .deny, source: .modeDefault(.alert), reason: "")) == nil)
    }

    @Test(arguments: [(-1.0, "Resuming"), (0, "Resuming"), (0.2, "1 s left"), (30, "30 s left"), (60, "60 s left"), (61, "2 min left"),
                      (900, "15 min left"), (3540, "59 min left"), (3541, "1 h left"), (3600, "1 h left"), (3660, "1 h 1 min left"),
                      (7200, "2 h left"), (7201, "2 h 1 min left")])
    func thePauseCountsDown(remaining: Double, text: String) {
        #expect(PauseTimeLeft.text(remaining: remaining) == text)
    }

    @Test func theCountdownTicksEachMinuteThenEachSecond() {
        let start = Date(timeIntervalSinceReferenceDate: 0)
        let ticks = Array(PauseCountdownSchedule(until: start + 150).entries(from: start, mode: .normal)).map { $0.timeIntervalSince(start) }
        #expect(ticks.prefix(3) == [0, 60, 90])
        #expect(Array(ticks.dropFirst(2)) == Array(stride(from: 90.0, through: 150, by: 1)))
        #expect(ticks.last == 150)
        #expect(Array(PauseCountdownSchedule(until: start).entries(from: start, mode: .normal)) == [start])
    }
}
