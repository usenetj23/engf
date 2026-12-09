import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Waiting alerts and unknown servers") struct PendingAlertRecallTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator(), alertQueue: AlertQueue())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private let unknown = PendingAlert(app: T.browser, endpoint: Endpoint(host: nil, ip: "::", port: 443, transport: .quic))

    @Test func askingForTheWaitingAlertsSignalsThePanel() throws {
        let m = try model()
        m.showPendingAlerts()
        #expect(m.alertPanelRequest == 0)
        m.enqueueAlert(unknown)
        m.showPendingAlerts()
        #expect(m.alertPanelRequest == 1)
    }

    @Test func alertWithoutServerOffersOnlyAnyServerOnce() {
        #expect(ConnectionAlertView.serverScopes(for: unknown) == [.any])
        #expect(ConnectionAlertView.initialRemember(for: unknown, preferred: .forever) == .once)
        let known = PendingAlert(app: T.browser, endpoint: Endpoint(host: "a.example.com", ip: "::", port: 443, transport: .quic))
        #expect(ConnectionAlertView.serverScopes(for: known) == [.host, .domain, .any])
        #expect(ConnectionAlertView.initialRemember(for: known, preferred: .forever) == .forever)
    }

    @Test func noNameLookupForAnUnknownAddress() throws {
        #expect(try model().canLookUpName(for: unknown) == false)
    }

    @Test func monitorAnswersMakeNoRuleWithoutAServer() throws {
        let m = try model()
        let connection = Connection(app: T.browser, endpoint: unknown.endpoint, direction: .outgoing,
                                    verdict: Verdict(action: .deny, source: .modeDefault(.alert), reason: "test"))
        let before = m.rules.count
        #expect(m.setDecision(.allow, for: connection) == nil)
        #expect(m.allowBlocked(connection) == nil)
        #expect(m.rules.count == before)
    }
}
