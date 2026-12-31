import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Unusual uploads in the feed") struct UnusualUploadFeedTests {
    private static let mb: UInt64 = 1 << 20
    private let app = AppIdentity(name: "Notes", path: "/usr/local/bin/notes", signing: CodeSigning(kind: .adHoc))
    private let noon = Calendar.current.date(bySettingHour: 12, minute: 0, second: 0, of: Date()) ?? Date()

    private func day(_ back: Int, _ time: Date) -> Date { Calendar.current.date(byAdding: .day, value: -back, to: time) ?? time }

    private func ledger(knownDays: Int = 8) -> TrafficLedger {
        var ledger = TrafficLedger()
        for back in 1 ... knownDays { ledger.record(app: app, at: day(back, noon), bytesOut: 2 * Self.mb) }
        return ledger
    }

    @Test func oneFindingSaysHowMuchAndKeepsItsMoment() throws {
        var ledger = ledger()
        ledger.record(app: app, at: noon.addingTimeInterval(-3_600), bytesOut: 60 * Self.mb)
        #expect(UnusualUpload.findings(in: ledger, now: noon).isEmpty)
        ledger.record(app: app, at: noon.addingTimeInterval(-1_800), bytesOut: 60 * Self.mb)
        let first = try #require(UnusualUpload.findings(in: ledger, now: noon).first)
        #expect(first.kind == .unusualUpload && first.entity == "app:Notes" && first.occurredAt == noon.addingTimeInterval(-1_800))
        #expect(first.message.hasPrefix("Notes sent ") && first.message.contains("Its usual day was"))
        ledger.record(app: app, at: noon, bytesOut: 500 * Self.mb)
        let later = UnusualUpload.findings(in: ledger, now: noon.addingTimeInterval(60))
        #expect(later.count == 1 && later.first?.id == first.id && later.first?.occurredAt == first.occurredAt)
    }

    @Test func theFindingOutlivesMidnightButNotADay() {
        var ledger = ledger()
        let evening = noon.addingTimeInterval(11 * 3_600)
        ledger.record(app: app, at: evening, bytesOut: 300 * Self.mb)
        #expect(UnusualUpload.findings(in: ledger, now: evening.addingTimeInterval(2 * 3_600)).map(\.occurredAt) == [evening])
        #expect(UnusualUpload.findings(in: ledger, now: evening.addingTimeInterval(25 * 3_600)).isEmpty)
    }

    @Test func aProgramKnownForLessThanAWeekIsLeftOut() {
        var ledger = ledger(knownDays: 6)
        ledger.record(app: app, at: noon, bytesOut: 900 * Self.mb)
        #expect(UnusualUpload.findings(in: ledger, now: noon).isEmpty)
    }

    @Test func theFeedShowsItUnlessTheKindIsTurnedOff() {
        let m = AppModel.preview
        m.ledger = ledger()
        m.ledger.record(app: app, at: noon, bytesOut: 900 * Self.mb)
        m.refreshSecurityIntelligence(now: noon)
        #expect(m.securityAlerts.filter { $0.kind == .unusualUpload }.count == 1)
        m.updateSettings { $0.alertsIgnoredKinds = [SecurityAlertKind.unusualUpload.rawValue] }
        m.refreshSecurityIntelligence(now: noon)
        #expect(!m.securityAlerts.contains { $0.kind == .unusualUpload })
    }
}
