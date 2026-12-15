import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Link quality switch in the editor and the monitor") struct LinkQualityModelTests {
    private func draft() -> RuleDraft {
        var d = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(), groupID: UUID()))
        d.routeKind = .interface
        d.routeInterface = "en0"
        return d
    }

    @Test func theSwitchIsOffByDefaultAndSavedWhenChosen() throws {
        guard case .success(let plain) = draft().build() else { Issue.record("did not build"); return }
        #expect(plain.routeFallback == nil)
        var d = draft()
        d.fallbackOn = true
        d.fallbackInterface = "en14"
        d.fallbackLatency = "200"
        d.fallbackLoss = ""
        guard case .success(let rule) = d.build() else { Issue.record("did not build"); return }
        #expect(rule.routeFallback == RouteFallback(interface: "en14", maxLatencyMilliseconds: 200, maxLossPercent: nil))
        let reopened = RuleDraft(rule: rule)
        #expect(reopened.fallbackOn && reopened.fallbackInterface == "en14" && reopened.fallbackLatency == "200" && reopened.fallbackLoss == "")
    }

    @Test func badFallbacksAreRefused() {
        var d = draft()
        d.fallbackOn = true
        d.fallbackInterface = "en0"
        if case .success = d.build() { Issue.record("the route itself is no fallback") }
        d.fallbackInterface = "en14"
        d.fallbackLatency = ""
        d.fallbackLoss = ""
        if case .success = d.build() { Issue.record("a switch needs a limit") }
        d.fallbackLatency = "abc"
        if case .success = d.build() { Issue.record("a limit is a number") }
        var proxy = draft()
        proxy.routeKind = .socks5; proxy.proxyHost = "10.0.0.2"; proxy.proxyPort = "1080"
        proxy.fallbackOn = true; proxy.fallbackInterface = "en14"
        if case .success(let rule) = proxy.build() { #expect(rule.routeFallback == nil) } else { Issue.record("did not build") }
    }

    @Test func monitorSwitchesAndReportsOnlyChanges() async {
        let monitor = LinkQualityMonitor()
        monitor.runsOnItsOwn = false
        let id = UUID()
        let limits = RouteFallback(interface: "en14", maxLatencyMilliseconds: 100, maxLossPercent: nil)
        nonisolated(unsafe) var primaryLatency = 300.0
        monitor.probe = { name in .reply(milliseconds: name == "en0" ? primaryLatency : 10) }
        var changes: [LinkChange] = []
        monitor.onChange = { changes += $0 }
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        monitor.watch([LinkWatch(ruleID: id, primary: "en0", fallback: limits)], now: start)
        for i in 0..<4 { await monitor.round(now: start.addingTimeInterval(Double(i) * 5)) }
        #expect(changes.map(\.to) == [.fallback])
        #expect(monitor.fallbackRules == [id] && monitor.statuses[id]?.state == .fallback)
        #expect(monitor.watch([], now: start.addingTimeInterval(30)))
        #expect(monitor.fallbackRules.isEmpty && monitor.statuses.isEmpty)
        primaryLatency = 5
    }
}
