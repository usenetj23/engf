import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("After the clock was set back") struct ClockSetBackTests {
    private let now = Date(), later = Date().addingTimeInterval(30 * 86_400)

    private func finding(_ kind: SecurityAlertKind, _ entity: String) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: .warning, message: "m", entity: entity, appNames: ["Tool"], occurredAt: now)
    }

    @Test func findingsClearedInTheFutureDoNotHideNewOnes() {
        let m = AppModel.preview
        m.raiseSticky(finding(.beacon, "c2.example"), keepFirstDate: false)
        m.updateSettings { $0.alertsClearedAt = later }
        m.refreshSecurityIntelligence(now: now)
        #expect(m.settings.alertsClearedAt == nil && m.securityAlerts.contains { $0.entity == "c2.example" })
        m.updateSettings { $0.alertsClearedAt = now.addingTimeInterval(1) }
        m.refreshSecurityIntelligence(now: now)
        #expect(m.settings.alertsClearedAt != nil && !m.securityAlerts.contains { $0.entity == "c2.example" }, "a second ahead is no clock set back")
    }

    @Test func aReactionInTheFutureStopsABlockForADayAtMost() throws {
        let m = AppModel.preview, found = finding(.beacon, "c2.bad.example")
        m.setDetectionPolicy(.init(block: .day), for: .beacon)
        m.handledReactions[found.id] = later
        m.settleMarks(now: now)
        m.reactToFindings([found], now: now.addingTimeInterval(60))
        #expect(m.rules.isEmpty, "a block the user removed does not come back")
        m.reactToFindings([found], now: now.addingTimeInterval(86_401))
        #expect(m.rules.contains { $0.action == .deny && $0.condition.server == .host("c2.bad.example") })
    }

    @Test func aFindingHandledInTheFutureDoesNotCutTheMacOffAgain() {
        let m = AppModel.preview
        m.updateSettings { $0.autoLockdownOnCritical = true }
        var alert = finding(.beacon, "c2.example")
        alert.severity = .critical
        m.raiseSticky(alert, keepFirstDate: false)
        m.handledCriticals[alert.id] = later
        m.refreshSecurityIntelligence(now: now)
        #expect(m.securityAlerts.contains { $0.id == alert.id } && !m.lockdown && m.handledCriticals[alert.id] == now)
    }

    @Test func aHistoryBegunInTheFutureIsYoungFromNowOn() {
        var ledger = NewAppLedger()
        ledger.historyBegins(at: later)
        #expect(ledger.settle(at: now) && ledger.historyBegan == now && !ledger.settle(at: now))
        #expect(!ledger.isNew(at: now) { nil } && ledger.isNew(at: now.addingTimeInterval(8 * 86_400)) { nil })
    }

    @Test func anOffenseInTheFutureCountsTheNextOne() {
        var ledger = OffenseLedger()
        ledger.record(.portScan, entity: "203.0.113.9", first: later, last: later, isLasting: false)
        #expect(ledger.settle(at: now) && !ledger.settle(at: now))
        ledger.record(.portScan, entity: "203.0.113.9", first: now.addingTimeInterval(60), last: now.addingTimeInterval(90), isLasting: false)
        #expect(ledger.offenses.values.first?.count == 2)
    }

    @Test func minutesCountedInTheFutureDoNotStopTheComparison() {
        let m = AppModel.preview, completed = TrafficLedger.bucketStart(now, .minute) - TrafficResolution.minute.rawValue
        m.volumeBaselines["tool"] = TrafficBaseline(mean: 1_000_000, spread: 0, samples: 3)
        m.baselineLastBucket = completed + 86_400
        _ = m.updateVolumeBaselines(now: now)
        #expect(m.baselineLastBucket == completed && m.volumeBaselines["tool"]?.samples == 4)
        _ = m.updateVolumeBaselines(now: now)
        #expect(m.volumeBaselines["tool"]?.samples == 4)
    }
}
