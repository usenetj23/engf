import Foundation
import Testing
@testable import ENGFCore

@Suite("Link quality") struct LinkQualityTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let limits = RouteFallback(interface: "en14", maxLatencyMilliseconds: 100, maxLossPercent: 30)

    private func watch(_ id: UUID) -> LinkWatch { LinkWatch(ruleID: id, primary: "en0", fallback: limits) }

    private func fallbackRules(_ tracker: LinkTracker) -> [UUID] {
        tracker.statuses(now: t0).filter { $0.value.state == .fallback }.map(\.key)
    }

    private func round(_ tracker: LinkTracker, _ primary: LinkTracker.Probe, _ alternative: LinkTracker.Probe, at time: Date) -> [LinkChange] {
        tracker.ingest(["en0": primary, "en14": alternative], now: time)
    }

    @Test func trackerSwitchesOnProbesAndRecovers() {
        let id = UUID()
        let tracker = LinkTracker()
        tracker.watch([watch(id)])
        #expect(tracker.interfaces == ["en0", "en14"])
        var changes: [LinkChange] = []
        for i in 0..<6 { changes += round(tracker, .reply(milliseconds: 300), .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)) }
        #expect(changes.map(\.to) == [.fallback] && changes.first?.ruleID == id)
        #expect(fallbackRules(tracker) == [id])
        #expect(changes.first?.status.primary.latencyMilliseconds == 300)
        var back: [LinkChange] = []
        for i in 6..<40 { back += round(tracker, .reply(milliseconds: 10), .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)) }
        #expect(back.map(\.to) == [.primary])
        #expect(fallbackRules(tracker).isEmpty)
        #expect(tracker.statuses(now: t0.addingTimeInterval(195))[id]?.state == .primary)
    }

    @Test func aMissingGatewayIsNotJudgedAndChangedWatchesStartAgain() {
        let id = UUID()
        let tracker = LinkTracker()
        tracker.watch([watch(id)])
        for i in 0..<6 { #expect(round(tracker, .noGateway, .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)).isEmpty) }
        #expect(fallbackRules(tracker).isEmpty)
        for i in 6..<12 { _ = round(tracker, .lost, .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)) }
        #expect(fallbackRules(tracker) == [id])
        var edited = watch(id)
        edited.fallback.maxLatencyMilliseconds = 200
        tracker.watch([edited])
        #expect(fallbackRules(tracker).isEmpty)
        tracker.watch([])
        #expect(tracker.interfaces.isEmpty && tracker.statuses(now: t0)[id] == nil)
    }

    @Test func watchesComeFromEnabledAllowRulesWithAValidFallback() {
        var rule = Fx.rule(.allow)
        rule.routeVia = .interface(name: "en0")
        rule.routeFallback = RouteFallback(interface: "en14")
        var off = rule; off.isEnabled = false
        var deny = Fx.rule(.deny); deny.routeVia = rule.routeVia; deny.routeFallback = rule.routeFallback
        var plain = Fx.rule(.allow); plain.routeVia = .interface(name: "en0")
        #expect(LinkWatch.watches(in: [rule, off, deny, plain]).map(\.ruleID) == [rule.id])
    }

    @Test func fallbackProblems() {
        #expect(RouteFallback(interface: "en14").problem == nil)
        #expect(RouteFallback(interface: "").problem != nil)
        #expect(RouteFallback(interface: "en14", maxLatencyMilliseconds: nil, maxLossPercent: nil).problem != nil)
        #expect(RouteFallback(interface: "en14", maxLatencyMilliseconds: 1, maxLossPercent: nil).problem != nil)
        #expect(RouteFallback(interface: "en14", maxLatencyMilliseconds: nil, maxLossPercent: 100).problem != nil)
        let text = RouteFallback(interface: "en14").phrase(primary: "en0")
        #expect(text == "when en0 is poor (latency above 150 ms or loss above 20 percent) use en14")
    }
}
