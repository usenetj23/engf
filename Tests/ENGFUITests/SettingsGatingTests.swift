import Foundation
import Testing
@testable import ENGFUI
import ENGFCore

@Suite("Settings gating") struct SettingsGatingTests {
    private func roundTrip(_ settings: AppSettings) throws -> AppSettings {
        try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
    }

    @Test func inspectionChoicesSurviveTurningItOff() throws {
        var on = AppSettings()
        on.inspectionEnabled = true
        on.inspectionBlocksMismatch = true
        on.inspectionBlocksWeakTls = true
        on.recordsTlsPosture = true
        on.intrusionDetection = true
        on.intrusionPrevention = true
        on.keepsEvidence = true

        var off = on
        off.inspectionEnabled = false
        var back = try roundTrip(off)
        back.inspectionEnabled = true
        #expect(back == on)
    }

    @Test func syslogChoicesSurviveClearingTheServer() throws {
        var on = AppSettings()
        on.syslogTarget = "logs.example:6514"
        on.syslogTransport = .tls
        on.syslogFormat = .cef
        on.syslogPinnedSHA256 = String(repeating: "ab", count: 32)
        on.syslogAuditRecords = true

        var off = on
        off.syslogTarget = ""
        var back = try roundTrip(off)
        back.syslogTarget = on.syslogTarget
        #expect(back == on)
    }

    @Test func theReportFolderSurvivesTurningReportsOff() throws {
        var on = AppSettings()
        on.reportSchedule = .weekly
        on.reportFolderBookmark = Data([1, 2, 3])

        var off = on
        off.reportSchedule = .off
        var back = try roundTrip(off)
        #expect(back.reportFolderBookmark == on.reportFolderBookmark)
        back.reportSchedule = .weekly
        #expect(back == on)
    }
}
