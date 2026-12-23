import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Looking a program up") struct ProgramLookupTests {
    private let hash = String(repeating: "a", count: 64)

    private func model(_ change: (inout AppSettings) -> Void = { _ in }) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        change(&m.settings)
        return m
    }

    private func alert(_ signing: CodeSigning = .adHoc) -> PendingAlert {
        PendingAlert(app: AppIdentity(name: "Tool", path: "/opt/tool", signing: signing),
                     endpoint: Endpoint(host: "nas.local", ip: "192.168.1.10", port: 443, transport: .tcp))
    }

    @Test func isOfferedOnceTurnedOnAndNeverForApplesPrograms() throws {
        let off = try model(), on = try model { $0.lookUpPrograms = true }
        let key = try model { $0.threatIntelProvider = .virustotal; $0.threatIntelAPIKey = "k" }
        #expect(!off.offersProgramLookup(alert().app) && !off.hasLookupServices && !off.features.programs)
        for m in [on, key] {
            #expect(m.offersProgramLookup(alert().app) && !m.offersProgramLookup(alert(.apple).app))
            #expect(m.hasLookupServices && m.alertShowsInsight)
            #expect(m.hasSomethingToCheck(alert()) && !m.hasSomethingToCheck(alert(.apple)), "the destination is local")
        }
    }

    @Test func nothingIsSentWhileItIsOffOrPaused() async throws {
        let now = Date(timeIntervalSince1970: 1_796_000_000)
        let off = try model()
        await off.lookUpAtOpenHash(hash)
        #expect(off.openHashProblems[hash]?.contains("Turn on") == true && off.openHashReports.isEmpty)
        let paused = try model { $0.lookUpPrograms = true }
        paused.clock = { now }
        paused.openHashPausedUntil = now.addingTimeInterval(60)
        await paused.lookUpAtOpenHash(hash)
        #expect(paused.openHashProblems[hash]?.contains("no more lookups until") == true && paused.openHashReports.isEmpty)
    }

    @Test func theAlertAndTheModelHearWhatWasSaid() throws {
        let m = try model { $0.lookUpPrograms = true }, a = alert()
        var report = OpenHashReport(sha256: hash, verdict: .suspicious)
        report.reason = "Legitimate tool"
        m.openHashReports[hash] = report
        #expect(m.checkResults(for: a).isEmpty && !m.hasLookedUp(a), "its file was not read for this alert")
        m.alertProgramHashes[a.id] = hash
        m.virusTotalReports[hash] = VirusTotalReport(target: .file(hash), found: false)
        #expect(m.checkResults(for: a).map(\.text) == ["OpenHash, program: Suspicious (Legitimate tool)", "VirusTotal, program: no record"])
        #expect(m.checkResults(for: a).map(\.isWarning) == [true, false])
        #expect(m.hasLookedUp(a) && m.alertFacts(a).contains("Legitimate tool"))
    }
}
