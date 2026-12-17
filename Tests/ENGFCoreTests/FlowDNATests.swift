import Foundation
import Testing
@testable import ENGFCore


private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

private func app(_ name: String, path: String? = nil) -> AppIdentity {
    AppIdentity(name: name, path: path ?? "/Applications/\(name).app/Contents/MacOS/\(name)",
                signing: CodeSigning(kind: .unsigned))
}

private let allow = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")

private func flow(_ application: AppIdentity, host: String, count: Int, sent: UInt64, received: UInt64,
                  first: Date, last: Date, ip: String = "203.0.113.7") -> Connection {
    Connection(app: application, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp),
               bytesSent: sent, bytesReceived: received, connectionCount: count,
               firstSeen: first, lastSeen: last, verdict: allow)
}

private func browsing(_ application: AppIdentity) -> [Connection] {
    (0..<12).map { i in
        flow(application, host: "site\(i).example", count: 4, sent: 400, received: 4_000,
             first: t0, last: t0.addingTimeInterval(300), ip: "198.51.100.\(i)")
    }
}

private func exfil(_ application: AppIdentity, host: String = "dropbucket.example", at offset: TimeInterval = 0) -> Connection {
    flow(application, host: host, count: 30, sent: 30_000_000, received: 3_000,
         first: t0.addingTimeInterval(offset), last: t0.addingTimeInterval(offset + 3_000),
         ip: "192.0.2.88")
}

@Suite("FlowDNA drift")
struct FlowDNATests {

    @Test("profile(for:) computes flows, ratio, entropy and rhythm from aggregates")
    func profileFromAggregates() throws {
        let profile = FlowDNA.profile(for: [
            flow(app("Testbed"), host: "a.example", count: 3, sent: 300, received: 300, first: t0, last: t0.addingTimeInterval(20)),
            flow(app("Testbed"), host: "b.example", count: 1, sent: 100, received: 0, first: t0, last: t0),
        ])
        #expect(profile.flows == 4)
        #expect(profile.meanFlowBytes == 150)
        #expect(abs(profile.outInRatio - 4.0 / 3.0) < 1e-9)
        #expect(abs(profile.logOutInRatio - log10(4.0 / 3.0)) < 1e-9)
        #expect(abs(profile.destEntropy - 0.8112781) < 1e-5)
        #expect(profile.rhythmCV == 0)
        #expect(profile.bytesOut == 400 && profile.bytesIn == 300)
    }


    @Test("Nothing is scored before the 30-flow floor; learning is silent")
    func learnsSilently() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        let snapshot = [flow(firefox, host: "one.example", count: 10, sent: 100, received: 900,
                             first: t0, last: t0.addingTimeInterval(100))]
        #expect(store.observe(snapshot, now: t0).isEmpty)
        #expect(store.baseline(for: "Firefox") == nil)
        #expect(store.status.learning == 1 && store.status.baselined == 0)

        #expect(store.observe(browsing(firefox) + snapshot, now: t0.addingTimeInterval(600)).isEmpty)
        let baseline = store.baseline(for: "firefox")
        #expect(baseline?.flows == 58)
        #expect(store.status.baselined == 1)
    }


    @Test("Browsing → single funnelled upload drifts three features and fires")
    func funnellingUploadFires() throws {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        #expect(store.observe(browsing(firefox), now: t0).isEmpty)

        let results = store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_600))
        let result = try #require(results.first)
        #expect(results.count == 1)
        #expect(result.process == "Firefox")
        #expect(result.driftedFeatureCount == 3)
        #expect(abs(result.score - 0.75) < 1e-12)
        #expect(result.reasons.contains { $0.hasPrefix("mean burst size shifted") })
        #expect(result.reasons.contains { $0.hasPrefix("out:in ratio inverted") })
        #expect(result.reasons.contains { $0.hasPrefix("destinations funneled") })
        #expect(!result.reasons.contains { $0.hasPrefix("rhythm changed") })
        #expect(result.message.contains("changed its network metabolism"))
        #expect(result.message.contains("Re-baseline to dismiss"))
        #expect(result.suggestedSeverity == .warning)
    }

    @Test("One drifted feature stays under Wiretap's two-feature threshold")
    func singleFeatureDoesNotFire() {
        let store = FlowDNAStore()
        let backup = app("BackupAgent")
        #expect(store.observe(browsing(backup), now: t0).isEmpty)
        let bigger = (0..<12).map { i in
            flow(backup, host: "bulk\(i).example", count: 4, sent: 4_000, received: 40_000,
                 first: t0.addingTimeInterval(600), last: t0.addingTimeInterval(900), ip: "192.0.2.\(i)")
        }
        let results = store.observe(browsing(backup) + bigger, now: t0.addingTimeInterval(3_600))
        #expect(results.isEmpty)
    }

    @Test("Rhythm collapse is scored when the baseline rhythm was measurable")
    func rhythmCollapseScores() throws {
        let store = FlowDNAStore()
        let mail = app("Mail")
        let baseline = (0..<12).map { i -> Connection in
            let span: TimeInterval = i.isMultiple(of: 2) ? 60 : 600
            return flow(mail, host: "mx\(i).example", count: 4, sent: 400, received: 4_000,
                        first: t0, last: t0.addingTimeInterval(span), ip: "198.51.100.\(i)")
        }
        #expect(store.observe(baseline, now: t0).isEmpty)
        let learned = try #require(store.baseline(for: "Mail"))
        #expect(learned.rhythmCV > FlowDNAStore.rhythmTrustFloor)

        let steady = (0..<12).map { i in
            flow(mail, host: "outbound\(i).example", count: 4, sent: 4_000, received: 400,
                 first: t0.addingTimeInterval(600), last: t0.addingTimeInterval(780), ip: "192.0.2.\(i)")
        }
        let results = store.observe(baseline + steady, now: t0.addingTimeInterval(3_600))
        let result = try #require(results.first)
        #expect(result.reasons.contains { $0.hasPrefix("rhythm changed") })
        #expect(result.reasons.contains { $0.hasPrefix("out:in ratio inverted") })
        #expect(result.driftedFeatureCount == 2)
    }


    @Test("Cooldown suppresses the next window, then drift can fire again")
    func cooldownPerProcess() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        _ = store.observe(browsing(firefox), now: t0)
        #expect(store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_600)).count == 1)
        #expect(store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_700)).isEmpty)
        let inside = store.observe(browsing(firefox) + [exfil(firefox, host: "drop2.example", at: 7_000)],
                                   now: t0.addingTimeInterval(4_000))
        #expect(inside.isEmpty)
        let later = store.observe(browsing(firefox) + [exfil(firefox, host: "drop3.example", at: 20_000)],
                                  now: t0.addingTimeInterval(3_600 + 7_201))
        #expect(later.count == 1)
    }

    @Test("Dismiss silences a process; re-baseline clears it and moves the baseline")
    func dismissAndRebaseline() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        _ = store.observe(browsing(firefox), now: t0)
        store.dismiss(process: "FIREfox")
        #expect(store.isDismissed(process: "firefox"))
        #expect(store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_600)).isEmpty)

        #expect(store.rebaseline(process: "firefox"))
        #expect(!store.isDismissed(process: "firefox"))
        let moved = store.baseline(for: "firefox")
        #expect((moved?.flows ?? 0) >= 48)
        #expect(store.rebaseline(process: "never seen") == false)

        let results = store.observe(browsing(firefox) + [exfil(firefox, host: "drop2.example", at: 9_000)],
                                    now: t0.addingTimeInterval(3_600))
        #expect(results.count == 1)
    }

    @Test("reset(process:) forgets the process entirely")
    func resetProcess() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        _ = store.observe(browsing(firefox), now: t0)
        #expect(store.baseline(for: "Firefox") != nil)
        store.reset(process: "Firefox")
        #expect(store.baseline(for: "Firefox") == nil)
        #expect(store.status.baselined == 0 && store.status.learning == 0)
    }

    @Test("A rolling 24 h window that shrinks does not corrupt the metabolism")
    func rollingWindowRegression() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        let full = browsing(firefox)
        _ = store.observe(full, now: t0)
        let aged = full.map { c in
            flow(firefox, host: c.endpoint.host ?? "", count: 1, sent: 0, received: 0,
                 first: c.firstSeen, last: c.lastSeen, ip: c.endpoint.ip)
        }
        #expect(store.observe(aged, now: t0.addingTimeInterval(300)).isEmpty)
        let results = store.observe(aged + [exfil(firefox)], now: t0.addingTimeInterval(3_600))
        #expect(results.count == 1)
    }

    @Test("Cursors of connections that left the history are dropped, the others kept, and the findings stay the same")
    func cursorsFollowTheHistory() {
        let kept = FlowDNAStore(), pruned = FlowDNAStore()
        let firefox = app("Firefox"), other = app("Other")
        let history = browsing(firefox)
        for store in [kept, pruned] { _ = store.observe(history + browsing(other), now: t0) }
        #expect(pruned.cursorCount == 24)

        let later = t0.addingTimeInterval(100_000), ids = Set(history.map(\.id))
        pruned.forgetConnections(before: later, historyCount: 24) { _ in false }
        pruned.forgetConnections(before: t0, historyCount: 0) { _ in false }
        #expect(pruned.cursorCount == 24)
        pruned.forgetConnections(before: later, historyCount: 12) { ids.contains($0) }
        #expect(pruned.cursorCount == 12)

        for store in [kept, pruned] { #expect(store.observe(history, now: later).isEmpty) }
        let next = history + [exfil(firefox, at: 100_000)]
        let found = [kept, pruned].map { $0.observe(next, now: later.addingTimeInterval(3_600)) }
        #expect(found[0].count == 1 && found[0] == found[1])
    }

    @Test("Two processes drift independently and report in a stable order")
    func perProcessIndependence() throws {
        let store = FlowDNAStore()
        let a = app("Alpha"), b = app("Beta")
        _ = store.observe(browsing(a) + browsing(b), now: t0)
        let results = store.observe(browsing(a) + browsing(b) + [exfil(a), exfil(b, host: "other.example", at: 6_000)],
                                    now: t0.addingTimeInterval(3_600))
        #expect(results.map(\.process) == ["Alpha", "Beta"])
        #expect(results.allSatisfy { $0.driftedFeatureCount >= FlowDNAStore.defaultDriftThreshold })
        #expect(store.baseline(for: "Alpha")?.flows == 48)
        #expect(store.baseline(for: "Beta")?.destEntropy == store.baseline(for: "Alpha")?.destEntropy)
    }

    @Test("Pure drift scoring is a function of two profiles")
    func pureDriftScoring() {
        let baseline = FlowDNA(meanFlowBytes: 1_000, rhythmCV: 0.5, outInRatio: 0.1, logOutInRatio: -1,
                               destEntropy: 3.5, flows: 40)
        let calm = FlowDNA(meanFlowBytes: 1_200, rhythmCV: 0.5, outInRatio: 0.12, logOutInRatio: -0.92,
                           destEntropy: 3.4, flows: 40)
        let calmResult = FlowDNAStore.drift(baseline: baseline, live: calm, process: "Quiet", at: t0)
        #expect(calmResult.reasons.isEmpty && calmResult.score == 0)

        let wild = FlowDNA(meanFlowBytes: 90_000, rhythmCV: 0.02, outInRatio: 40, logOutInRatio: 1.6,
                           destEntropy: 0.4, flows: 40)
        let wildResult = FlowDNAStore.drift(baseline: baseline, live: wild, process: "Wild", at: t0)
        #expect(wildResult.driftedFeatureCount == 4)
        #expect(wildResult.score == 1.0)
        #expect(wildResult.reasons.contains { $0.contains("rhythm changed") })
    }
}
