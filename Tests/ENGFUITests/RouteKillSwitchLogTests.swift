import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Kill switch in the log") struct RouteKillSwitchLogTests {
    private let app = AppIdentity(name: "Curl", bundleID: nil, path: "/usr/bin/curl", signing: CodeSigning(kind: .adHoc))

    private func connection(_ host: String) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: host, ip: "192.0.2.7", port: 443, transport: .tcp),
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    @Test func aConnectionTheKillSwitchClosedReadsAsDenied() async throws {
        let m = AppModel(store: try Store(location: .memory))
        let blocked = connection("a.example"), routed = connection("b.example")
        m.handle(.opened(blocked)); m.handle(.opened(routed))
        m.handle(.routed(id: blocked.id, outcome: RouteOutcome(kind: .blocked, target: "en0")))
        m.handle(.routed(id: routed.id, outcome: RouteOutcome(kind: .via, target: "en0")))
        #expect(m.flows[blocked.id]?.verdict.action == .deny && m.flows[routed.id]?.verdict.action == .allow)
        let entries = try await m.logEntries(LogQuery(), range: nil)
        #expect(entries.first { $0.host == "a.example" }?.action == .deny)
        #expect(entries.first { $0.host == "b.example" }?.action == .allow)
    }

    @Test func aKillSwitchDenialSurvivesReevaluationAndCountsAsDenied() async throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults(); m.isLoaded = true
        m.setMode(.silentAllow); await m.settleVerdicts()
        let c = connection("a.example")
        m.handle(.opened(c))
        let start = TrafficLedger.bucketStart(c.lastSeen, .tenSeconds)
        #expect(m.ledger.cell(.tenSeconds, start: start, appID: app.id).denied == 0)
        m.handle(.routed(id: c.id, outcome: RouteOutcome(kind: .blocked, target: "en0")))
        m.handle(.routed(id: c.id, outcome: RouteOutcome(kind: .blocked, target: "en0")))
        #expect(m.ledger.cell(.tenSeconds, start: start, appID: app.id).denied == 1)
        await m.reevaluateVerdicts()
        #expect(m.flows[c.id]?.verdict.action == .deny)
    }

    @Test func aKillSwitchCountsOnlyTheClosedConnectionOfABusyRow() async throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults(); m.isLoaded = true
        m.setMode(.silentAllow); await m.settleVerdicts()
        let c = connection("busy.example")
        for _ in 0..<5 { m.handle(.opened(c)) }
        #expect((m.flows[c.id]?.connectionCount ?? 0) > 1)
        let start = TrafficLedger.bucketStart(c.lastSeen, .tenSeconds)
        m.handle(.routed(id: c.id, outcome: RouteOutcome(kind: .blocked, target: "en0")))
        #expect(m.ledger.cell(.tenSeconds, start: start, appID: app.id).denied == 1)
    }
}
