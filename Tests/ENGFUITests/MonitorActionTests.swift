import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Monitor action control") struct MonitorActionTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private let denied = Connection(app: T.browser, endpoint: Endpoint(host: "api.example.com", ip: "203.0.113.9", port: 443, transport: .tcp),
                                    direction: .outgoing, state: .blocked,
                                    verdict: Verdict(action: .deny, source: .oneTimeDecision, reason: "Denied because the alert was not answered in time"))

    @Test func showsTheRecordedVerdictWhileNoRuleDecides() throws {
        #expect(try model().chosenAction(for: denied) == .deny)
    }

    @Test(arguments: [RuleAction.allow, .ask, .deny])
    func showsTheRuleOnceOneDecides(action: RuleAction) throws {
        let m = try model()
        m.setDecision(action, for: denied)
        #expect(m.chosenAction(for: denied) == action)
    }
}
