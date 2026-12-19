import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Tamper signs in the model") struct TamperSignsModelTests {
    private func model() throws -> (AppModel, URL) {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("tamper-model-\(UUID().uuidString).jsonl")
        let m = AppModel(store: try Store(location: .memory))
        m.auditLog = AuditLog(url: url)
        return (m, url)
    }

    @Test func failedUnlocksAreCountedAndWrittenToTheAuditLog() throws {
        let (m, url) = try model()
        defer { try? FileManager.default.removeItem(at: url) }
        m.recordFailedUnlock(reason: "Authentication failed")
        m.recordFailedUnlock(reason: "bad\nline")
        #expect(m.failedUnlocks.count == 2)
        m.auditLog?.flush()
        let records = m.auditLog?.entries(limit: 10) ?? []
        #expect(records.filter { $0.event == "unlock failed" }.count == 2)
        #expect(!records.contains { $0.detail.contains("\n") })
        m.unlockSettings()
        #expect(m.failedUnlocks.count == 0)
    }

    @Test func aSettingChangeByTheUserIsTheLastChange() throws {
        let (m, url) = try model()
        defer { try? FileManager.default.removeItem(at: url) }
        m.updateSettings(by: .app) { $0.showAlerts.toggle() }
        #expect(m.lastConfigurationChange == nil)
        m.updateSettings(by: .user) { $0.showAlerts.toggle() }
        #expect(m.lastConfigurationChange?.kind == .settings)
        m.auditLog?.flush()
        #expect(ConfigurationChange.last(in: m.auditLog?.entries(limit: 10) ?? [])?.kind == .settings)
    }

    @Test func aFailedCheckRaisesOneCriticalFindingAndAPassClearsIt() throws {
        let (m, url) = try model()
        defer { try? FileManager.default.removeItem(at: url) }
        m.applySelfCheck(.failed([.appSignature("x")]), at: Date())
        #expect(m.selfIntegrityAlert?.severity == .critical)
        m.applySelfCheck(.passed, at: Date())
        #expect(m.selfIntegrityAlert == nil)
    }

    @Test func aVersionDifferenceAloneIsReportedOnlyAtTheRecheck() throws {
        let (m, url) = try model()
        defer { try? FileManager.default.removeItem(at: url) }
        let outcome = SelfIntegrity.Outcome.failed([.versionMismatch(running: "0.9", expected: "1.0")])
        m.applySelfCheck(outcome, at: Date())
        #expect(m.selfIntegrityAlert == nil)
        m.applySelfCheck(outcome, at: Date())
        #expect(m.selfIntegrityAlert != nil)
    }

    @Test func aFilterThatRunsAgainAfterAVersionDifferenceIsCheckedAgain() async throws {
        let (m, url) = try model()
        defer { try? FileManager.default.removeItem(at: url) }
        let outcome = SelfIntegrity.Outcome.failed([.versionMismatch(running: "0.9", expected: "1.0")])
        m.applySelfCheck(outcome, at: Date())
        m.applySelfCheck(outcome, at: Date())
        #expect(m.selfIntegrityAlert != nil)
        m.selfCheckInputs = { .init(appTeamID: nil, app: .invalid("ad hoc"), appVersion: "1") }
        m.receive(status: .monitoringOnly)
        #expect(m.selfIntegrityAlert != nil)
        m.receive(status: .active)
        for _ in 0..<200 where m.selfIntegrityAlert != nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(m.selfIntegrityAlert == nil)
        #expect(m.status == .active)
    }

    @Test func aBuildWithoutATeamWritesAnAuditNoteAndNoFinding() throws {
        let (m, url) = try model()
        defer { try? FileManager.default.removeItem(at: url) }
        m.applySelfCheck(SelfIntegrity.decide(.init(appTeamID: nil, app: .invalid("ad hoc"), appVersion: "1")), at: Date())
        m.auditLog?.flush()
        #expect(m.selfIntegrityAlert == nil)
        #expect(m.auditLog?.entries(limit: 5).first?.detail.contains("no team identifier") == true)
    }
}
