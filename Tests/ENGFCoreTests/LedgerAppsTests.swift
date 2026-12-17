import Foundation
import Testing
@testable import ENGFCore

@Suite("Applications of the traffic ledger") struct LedgerAppsTests {
    @Test func onlyNewAndChangedApplicationsAreSaved() {
        var ledger = TrafficLedger(), slack = Fx.slack
        ledger.record(app: slack, at: Fx.t0, bytesIn: 1)
        ledger.record(app: Fx.safari, at: Fx.t0, bytesIn: 1)
        #expect(Set(ledger.takeChangedApps().map(\.id)) == [slack.id, Fx.safari.id])
        ledger.record(app: slack, at: Fx.t0, bytesIn: 1)
        #expect(ledger.takeChangedApps().isEmpty)
        slack.signing.cdhash = "updated"
        ledger.record(app: slack, at: Fx.t0, bytesIn: 1)
        #expect(ledger.takeChangedApps() == [slack])
    }
}
