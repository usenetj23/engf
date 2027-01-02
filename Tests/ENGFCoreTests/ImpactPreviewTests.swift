import Foundation
import Testing
@testable import ENGFCore

@Suite("Impact preview") struct ImpactPreviewTests {
    typealias F = Fx

    private func preview(old: [Rule], new: [Rule], mode: OperatingMode = .alert, recent: [ConnectionRequest] = [F.req()],
                         open: [ConnectionRequest] = []) -> ImpactPreview {
        ImpactPreview.compute(old: F.engine(old, mode: mode), new: F.engine(new, mode: mode), recent: recent.map { .init($0, at: F.t0) }, open: open, now: F.t0)
    }

    @Test func aReportOnlyListIsNotABlock() {
        var list = F.blocklist(["*.tracker.example"])
        list.status = .reportOnly
        let request = F.req(host: "ads.tracker.example")
        let old = F.engine([], mode: .silentAllow)
        let reporting = F.engine([], blocklists: [list], mode: .silentAllow)
        let tried = ImpactPreview.compute(old: old, new: reporting, recent: [.init(request, at: F.t0)], open: [], now: F.t0)
        #expect(tried.denied.isEmpty && tried.allowed.isEmpty)
        list.status = .on
        let relaxed = ImpactPreview.compute(old: F.engine([], blocklists: [list], mode: .silentAllow), new: reporting,
                                            recent: [.init(request, at: F.t0)], open: [], now: F.t0)
        #expect(relaxed.allowed.count == 1 && relaxed.denied.isEmpty)
    }

    @Test func aNewDenyRuleListsTheConnectionAsNewlyDenied() {
        let result = preview(old: [F.rule(.allow)], new: [F.rule(.allow), F.rule(.deny, app: .app(AppRef(name: "Slack", path: F.slack.path, identifyBy: .path)))])
        #expect(result.total(.denied) == 1)
        #expect(result.denied.first?.appName == "Slack")
        #expect(result.denied.first?.examples.first == .init(target: "wss-primary.slack.com", port: 443, transport: .tcp,
                                                              direction: .outgoing, before: .allow))
        #expect(result.allowed.isEmpty && result.asked.isEmpty)
        #expect(result.checked == 1)
    }

    @Test func removingTheOnlyRuleInAlertModeAsks() {
        let result = preview(old: [F.rule(.allow)], new: [])
        #expect(result.total(.asked) == 1)
        #expect(result.asked.first?.examples.first?.before == .allow)
    }

    @Test func aModeChangeAllowsWhatNoRuleDecides() {
        let recent = [F.req(), F.req(F.safari, host: "apple.com"), F.req(F.node, host: "registry.npmjs.org")]
        let result = ImpactPreview.compute(old: F.engine([], mode: .silentDeny), new: F.engine([], mode: .silentAllow),
                                           recent: recent.map { .init($0, at: F.t0) }, open: [], now: F.t0)
        #expect(result.total(.allowed) == 3)
        #expect(result.allowed.count == 3)
    }

    @Test func nothingChangesWhenTheSameRulesDecide() {
        let rules = [F.rule(.deny)]
        #expect(preview(old: rules, new: rules).isEmpty)
    }

    @Test func appsAreSortedByCountAndExamplesAreCapped() {
        let many = (0..<(ImpactPreview.examplesPerApp + 5)).map { F.req(host: "h\($0).example.com") }
        let result = preview(old: [], new: [F.rule(.deny)], recent: many + [F.req(F.safari, host: "apple.com")])
        #expect(result.denied.map(\.appName) == ["Slack", "Safari"])
        #expect(result.denied[0].count == many.count)
        #expect(result.denied[0].examples.count == ImpactPreview.examplesPerApp)
    }

    @Test func aTemporaryDenyEndsTheOpenConnectionALastingOneDoesNot() {
        let temporary = F.rule(.deny, lifetime: .untilLogout)
        #expect(preview(old: [], new: [temporary], open: [F.req()]).ending.map(\.appName) == ["Slack"])
        #expect(preview(old: [], new: [F.rule(.deny)], open: [F.req()]).ending.isEmpty)
    }

    @Test func monitoringOnlyStillShowsWhatTheRulesDecide() {
        var old = RuleEngine.Configuration(rules: [F.rule(.allow)], groups: [F.group])
        old.monitorOnly = true
        var new = old
        new.rules = [F.rule(.deny)]
        let result = ImpactPreview.compute(old: RuleEngine(old), new: RuleEngine(new), recent: [.init(F.req(), at: F.t0)], open: [], now: F.t0)
        #expect(result.total(.denied) == 1)
    }

    @Test func decidingTurnsProtectionOnForTheComparison() {
        var c = RuleEngine.Configuration(rules: [], groups: [F.group])
        c.filterEnabled = false
        c.monitorOnly = true
        c.pause = FilterPause(until: nil)
        let deciding = ImpactPreview.deciding(c)
        #expect(deciding.filterEnabled && !deciding.monitorOnly && deciding.pause == nil)
    }

    @Test func recentKeepsTheLastDaysDistinctAndNewestFirst() {
        let verdict = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "")
        let endpoint = { (host: String) in Endpoint(host: host, ip: "203.0.113.1", port: 443, transport: .tcp) }
        let old = Connection(app: F.slack, endpoint: endpoint("old.example"), firstSeen: F.t0.addingTimeInterval(-8 * 86_400), verdict: verdict)
        let older = Connection(app: F.slack, endpoint: endpoint("a.example"), firstSeen: F.t0.addingTimeInterval(-3_600), verdict: verdict)
        let newer = Connection(app: F.slack, endpoint: endpoint("b.example"), firstSeen: F.t0.addingTimeInterval(-60), verdict: verdict)
        var twin = newer
        twin.id = "twin"
        let recent = ImpactPreview.recent([old, older, newer, twin], now: F.t0)
        #expect(recent.map(\.request.host) == ["b.example", "a.example"])
        #expect(ImpactPreview.recent([older, newer], now: F.t0, limit: 1).map(\.request.host) == ["b.example"])
    }

    @Test func aScheduledRuleIsJudgedAtTheHourOfTheConnection() throws {
        let calendar = Calendar.current, noon = calendar.startOfDay(for: F.t0).addingTimeInterval(12 * 3_600)
        let night = Schedule(name: "Night", windows: [.init(start: 23 * 60, end: 5 * 60)])
        var rule = F.rule(.deny)
        rule.scheduleID = night.id
        func engine(_ rules: [Rule]) -> RuleEngine {
            var c = RuleEngine.Configuration(rules: rules, groups: [F.group])
            c.schedules = [night]
            c.mode = .silentAllow
            return RuleEngine(ImpactPreview.deciding(c, now: noon))
        }
        func denied(at date: Date) -> Int {
            ImpactPreview.compute(old: engine([]), new: engine([rule]), recent: [.init(F.req(), at: date)], open: [], now: noon).total(.denied)
        }
        #expect(denied(at: noon.addingTimeInterval(-10 * 3_600)) == 1)
        #expect(denied(at: noon.addingTimeInterval(-3_600)) == 0)
    }

    @Test func aRuleThatIsOverHidesNoChange() {
        let over = F.rule(.allow, server: .host("wss-primary.slack.com"), lifetime: .until(F.t0.addingTimeInterval(-60)))
        func engine(_ rules: [Rule]) -> RuleEngine {
            var c = RuleEngine.Configuration(rules: rules, groups: [F.group])
            c.mode = .silentAllow
            return RuleEngine(ImpactPreview.deciding(c, now: F.t0))
        }
        let result = ImpactPreview.compute(old: engine([over]), new: engine([over, F.rule(.deny)]),
                                           recent: [.init(F.req(), at: F.t0.addingTimeInterval(-3_600))], open: [], now: F.t0)
        #expect(result.total(.denied) == 1)
    }

    @Test func thousandsOfConnectionsReplayQuickly() {
        let apps = (0..<50).map { AppIdentity(name: "App \($0)", bundleID: "com.example.app\($0)", path: "/Applications/App\($0).app", signing: .adHoc) }
        let recent = (0..<ImpactPreview.limit).map { i in
            ConnectionRequest(app: apps[i % apps.count], host: "host\(i).example.com", ip: "198.51.100.\(i % 250)", port: 443)
        }
        let old = F.engine((0..<200).map { F.rule(.allow, server: .domain("allowed\($0).example.com")) })
        let new = F.engine(old.configuration.rules + [F.rule(.deny, app: .app(AppRef(name: "App 0", path: "/Applications/App0.app", identifyBy: .path)))])
        let start = Date()
        let result = ImpactPreview.compute(old: old, new: new, recent: recent.map { .init($0, at: F.t0) }, open: Array(recent.prefix(500)), now: F.t0)
        let elapsed = Date().timeIntervalSince(start)
        #expect(result.total(.denied) == ImpactPreview.limit / apps.count)
        #expect(elapsed < 1.5)
    }
}
