import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rules offered while monitoring") struct MonitoringSuggestionTests {
    private func model() throws -> AppModel {
        let queue = AlertQueue()
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator(), alertQueue: queue)
        m.bootstrapDefaults()
        m.isLoaded = true
        m.setMonitorOnly(true)
        return m
    }

    private func connection(_ host: String, wouldHave: RuleAction? = .ask) -> Connection {
        Connection(app: T.browser, endpoint: Endpoint(host: host, ip: "203.0.113.9", port: 443, transport: .tcp), direction: .outgoing,
                   verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test", wouldHave: wouldHave))
    }

    @Test func offersARuleOnceForAConnectionThatWouldBeAsked() throws {
        let m = try model()
        m.suggestRule(for: connection("a.example.com"))
        m.suggestRule(for: connection("a.example.com"))
        m.suggestRule(for: connection("b.example.com", wouldHave: .deny))
        m.suggestRule(for: connection("c.example.com", wouldHave: nil))
        #expect(m.pendingAlerts.map(\.endpoint.host) == ["a.example.com"])
        #expect(m.pendingAlerts.first.map(m.isSuggestion) == true)
    }

    @Test func answeringMakesTheRuleAndClosesTheQuestion() async throws {
        let m = try model()
        m.suggestRule(for: connection("a.example.com"))
        let alert = try #require(m.pendingAlerts.first)
        await m.resolveAlert(alert, decision: AlertDecision(action: .deny, serverScope: .host, remember: .forever))
        #expect(m.pendingAlerts.isEmpty)
        #expect(m.rules.contains { $0.action == .deny && $0.condition.server == .host("a.example.com") })
    }

    @Test func stoppingMonitoringWithdrawsTheQuestions() throws {
        let m = try model()
        m.suggestRule(for: connection("a.example.com"))
        m.setMonitorOnly(false)
        #expect(m.pendingAlerts.isEmpty)
    }

    @Test func keepsTheQueueShort() throws {
        let m = try model()
        for i in 0..<40 { m.suggestRule(for: connection("h\(i).example.com")) }
        #expect(m.pendingAlerts.count == AppModel.suggestionLimit)
    }
}
