import Foundation
import Testing
@testable import ENGFCore

@Suite("Link quality") struct LinkQualityTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let limits = RouteFallback(interface: "en14", maxLatencyMilliseconds: 100, maxLossPercent: 30)

    private func window(_ values: [Double?], from start: Date, every seconds: TimeInterval = 5) -> LinkWindow {
        var w = LinkWindow()
        for (i, v) in values.enumerated() { w.add(v, at: start.addingTimeInterval(Double(i) * seconds)) }
        return w
    }

    @Test func windowKeepsThirtySecondsAndMeasuresLatencyAndLoss() {
        let w = window([10, 20, nil, 30], from: t0)
        let s = w.summary(now: t0.addingTimeInterval(15))
        #expect(s.count == 4)
        #expect(s.latencyMilliseconds == 20)
        #expect(s.lossPercent == 25)
        let later = w.summary(now: t0.addingTimeInterval(44))
        #expect(later.count == 1 && later.latencyMilliseconds == 30)
        #expect(LinkWindow().summary(now: t0) == .empty)
    }

    @Test func aLinkIsNotJudgedBeforeEnoughProbes() {
        let two = window([500, nil], from: t0).summary(now: t0.addingTimeInterval(5))
        #expect(!two.isMeasured && !two.isPoor(by: limits))
        let three = window([500, 500, 500], from: t0).summary(now: t0.addingTimeInterval(10))
        #expect(three.isPoor(by: limits))
    }

    @Test func thresholdsAreAboveNotAtAndAnySilenceIsPoor() {
        let at = window([100, 100, 100], from: t0).summary(now: t0.addingTimeInterval(10))
        #expect(!at.isPoor(by: limits))
        let lossy = window([10, nil, nil, 10], from: t0).summary(now: t0.addingTimeInterval(15))
        #expect(lossy.isPoor(by: limits))
        let latencyOnly = RouteFallback(interface: "en14", maxLatencyMilliseconds: 100, maxLossPercent: nil)
        #expect(!lossy.isPoor(by: latencyOnly))
        let silent = window([nil, nil, nil], from: t0).summary(now: t0.addingTimeInterval(10))
        #expect(silent.isPoor(by: latencyOnly))
    }

    private func summary(_ latency: Double?, loss: Double = 0, count: Int = 6) -> LinkSummary {
        LinkSummary(count: count, latencyMilliseconds: latency, lossPercent: loss)
    }

    @Test func switchesAtOnceAndBackOnlyAfterSixtyGoodSeconds() {
        var s = LinkSwitch()
        let poor = summary(400), good = summary(20), other = summary(15)
        #expect(s.evaluate(primary: good, alternative: other, limits: limits, now: t0) == nil)
        #expect(s.evaluate(primary: poor, alternative: other, limits: limits, now: t0.addingTimeInterval(5)) == .fallback)
        #expect(s.state == .fallback && s.since == t0.addingTimeInterval(5))
        #expect(s.evaluate(primary: good, alternative: other, limits: limits, now: t0.addingTimeInterval(10)) == nil)
        #expect(s.evaluate(primary: good, alternative: other, limits: limits, now: t0.addingTimeInterval(60)) == nil)
        #expect(s.evaluate(primary: poor, alternative: other, limits: limits, now: t0.addingTimeInterval(65)) == nil)
        #expect(s.evaluate(primary: good, alternative: other, limits: limits, now: t0.addingTimeInterval(70)) == nil)
        #expect(s.evaluate(primary: good, alternative: other, limits: limits, now: t0.addingTimeInterval(129)) == nil)
        #expect(s.evaluate(primary: good, alternative: other, limits: limits, now: t0.addingTimeInterval(130)) == .primary)
        #expect(s.state == .primary)
    }

    @Test func staysOnThePrimaryWhenTheFallbackIsNotKnownToBeBetter() {
        var s = LinkSwitch()
        let poor = summary(400)
        #expect(s.evaluate(primary: poor, alternative: .empty, limits: limits, now: t0) == nil)
        #expect(s.evaluate(primary: poor, alternative: summary(900), limits: limits, now: t0) == nil)
        #expect(s.evaluate(primary: poor, alternative: summary(nil, loss: 100), limits: limits, now: t0) == nil)
        #expect(s.state == .primary)
    }

    private func watch(_ id: UUID) -> LinkWatch { LinkWatch(ruleID: id, primary: "en0", fallback: limits) }

    private func round(_ tracker: inout LinkTracker, _ primary: LinkTracker.Probe, _ alternative: LinkTracker.Probe, at time: Date) -> [LinkChange] {
        tracker.ingest(["en0": primary, "en14": alternative], now: time)
    }

    @Test func trackerSwitchesOnProbesAndRecovers() {
        let id = UUID()
        var tracker = LinkTracker()
        tracker.watch([watch(id)])
        #expect(tracker.interfaces == ["en0", "en14"])
        var changes: [LinkChange] = []
        for i in 0..<6 { changes += round(&tracker, .reply(milliseconds: 300), .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)) }
        #expect(changes.map(\.to) == [.fallback] && changes.first?.ruleID == id)
        #expect(tracker.fallbackRules == [id])
        #expect(changes.first?.status.primary.latencyMilliseconds == 300)
        var back: [LinkChange] = []
        for i in 6..<40 { back += round(&tracker, .reply(milliseconds: 10), .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)) }
        #expect(back.map(\.to) == [.primary])
        #expect(tracker.fallbackRules.isEmpty)
        #expect(tracker.status(for: id, now: t0.addingTimeInterval(195))?.state == .primary)
    }

    @Test func aMissingGatewayIsNotJudgedAndChangedWatchesStartAgain() {
        let id = UUID()
        var tracker = LinkTracker()
        tracker.watch([watch(id)])
        for i in 0..<6 { #expect(round(&tracker, .noGateway, .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)).isEmpty) }
        #expect(tracker.fallbackRules.isEmpty)
        for i in 6..<12 { _ = round(&tracker, .lost, .reply(milliseconds: 20), at: t0.addingTimeInterval(Double(i) * 5)) }
        #expect(tracker.fallbackRules == [id])
        var edited = watch(id)
        edited.fallback.maxLatencyMilliseconds = 200
        tracker.watch([edited])
        #expect(tracker.fallbackRules.isEmpty)
        tracker.watch([])
        #expect(tracker.interfaces.isEmpty && tracker.status(for: id, now: t0) == nil)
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
