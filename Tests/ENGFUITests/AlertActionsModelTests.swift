import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Alert actions in the model") struct AlertActionsModelTests {
    private let alert = SecurityAlert(kind: .threatHit, severity: .critical, message: "threat", entity: "evil.example",
                                      appNames: [], occurredAt: Date())

    @Test func permanentBlockUpgradesTemporaryOne() {
        let m = AppModel.preview
        m.blockSecurityAlertTemporarily(alert)
        let denies = m.rules.filter { $0.action == .deny }
        #expect(denies.count == 1)
        guard case .until = denies.first?.lifetime else { Issue.record("expected a temporary rule"); return }
        m.blockSecurityAlert(alert)
        let after = m.rules.filter { $0.action == .deny }
        #expect(after.count == 1)
        #expect(after.first?.lifetime == .forever)
        #expect(after.first?.isUnapproved == false)
    }

    @Test func temporaryBlockLeavesPermanentOneAlone() {
        let m = AppModel.preview
        m.blockSecurityAlert(alert)
        m.blockSecurityAlertTemporarily(alert)
        let denies = m.rules.filter { $0.action == .deny }
        #expect(denies.count == 1)
        #expect(denies.first?.lifetime == .forever)
    }

    @Test func temporaryBlockIsApprovedAndShownOnTheAlert() {
        let m = AppModel.preview
        #expect(m.alertBlock(alert) == nil)
        m.blockSecurityAlertTemporarily(alert)
        let block = m.alertBlock(alert)
        #expect(block?.isUnapproved == false)
        guard case .until(let end)? = block?.lifetime else { Issue.record("expected a temporary rule"); return }
        #expect(m.alertBlock(alert, now: end.addingTimeInterval(1)) == nil)
    }
}
