import Foundation
import Testing
@testable import ENGFCore

private func record(_ sequence: Int, _ event: String, _ detail: String = "", at seconds: TimeInterval) -> AuditLog.Record {
    AuditLog.Record(sequence: sequence, time: Date(timeIntervalSince1970: seconds), event: event, detail: detail)
}

@Suite("Tamper signs") struct TamperSignsTests {
    @Test func tallyCountsFailuresAndResetsOnSuccess() {
        var tally = FailedUnlockTally()
        tally.recordFailure(at: Date(timeIntervalSince1970: 10))
        tally.recordFailure(at: Date(timeIntervalSince1970: 20))
        #expect(tally.count == 2)
        #expect(tally.first == Date(timeIntervalSince1970: 10))
        #expect(tally.last == Date(timeIntervalSince1970: 20))
        tally.recordSuccess()
        #expect(tally == FailedUnlockTally())
    }

    @Test func replayStopsAtTheNewestSuccessfulUnlock() {
        let newestFirst = [
            record(5, "unlock failed", "bad", at: 50), record(4, "finding", "x", at: 40),
            record(3, "unlock failed", "bad", at: 30), record(2, "unlock", at: 20), record(1, "unlock failed", "bad", at: 10),
        ]
        let tally = FailedUnlockTally.replay(newestFirst)
        #expect(tally.count == 2)
        #expect(tally.first == Date(timeIntervalSince1970: 30))
        #expect(tally.last == Date(timeIntervalSince1970: 50))
        #expect(FailedUnlockTally.replay([]).count == 0)
    }

    @Test func lastChangeIsTheNewestKnownOne() {
        let newestFirst = [record(3, "finding", at: 30), record(2, "configuration change", "profiles", at: 20),
                           record(1, "rule added", at: 10)]
        #expect(ConfigurationChange.last(in: newestFirst) == ConfigurationChange(kind: .profiles, time: Date(timeIntervalSince1970: 20)))
        #expect(ConfigurationChange.last(in: [record(2, "rule removed", at: 2), record(1, "configuration change", "settings", at: 1)])?.kind == .rules)
        #expect(ConfigurationChange.last(in: [record(1, "configuration change", "unknown kind", at: 1)]) == nil)
        #expect(ConfigurationChange.last(in: []) == nil)
    }

    @Test func failedUnlocksSurviveThroughTheAuditFile() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("tamper-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        let log = AuditLog(url: url)
        log.append(FailedUnlockTally.failedEvent, "x", at: Date(timeIntervalSince1970: 100))
        log.append(FailedUnlockTally.failedEvent, "y", at: Date(timeIntervalSince1970: 200))
        log.append(ConfigurationChange.event, "settings", at: Date(timeIntervalSince1970: 300))
        log.flush()
        let records = log.entries(limit: 100)
        #expect(FailedUnlockTally.replay(records).count == 2)
        #expect(ConfigurationChange.last(in: records)?.kind == .settings)
    }
}

@Suite("Self integrity") struct SelfIntegrityTests {
    private func inputs(team: String? = "TEAM123456", app: SelfIntegrity.Signature = .valid, filter: SelfIntegrity.Signature? = .valid,
                        filterTeam: String? = "TEAM123456", running: String? = "1.0 (7)") -> SelfIntegrity.Inputs {
        SelfIntegrity.Inputs(appTeamID: team, app: app, filter: filter, filterTeamID: filterTeam, runningFilterVersion: running,
                             appVersion: "1.0 (7)", embeddedFilterVersion: "1.0 (7)")
    }

    @Test func aMatchingSignedBuildPasses() {
        #expect(SelfIntegrity.decide(inputs()) == .passed)
        #expect(SelfIntegrity.decide(inputs(running: nil)) == .passed)
    }

    @Test func aBuildWithoutATeamIsSkippedNotFlagged() {
        for team in [nil, ""] as [String?] {
            let outcome = SelfIntegrity.decide(inputs(team: team, app: .invalid("ad hoc"), filter: .invalid("ad hoc"), filterTeam: nil, running: "0.9 (1)"))
            guard case .skipped(let why) = outcome else { Issue.record("expected skipped"); continue }
            #expect(why.contains("no team identifier"))
            #expect(SelfIntegrity.auditEntry(for: outcome).event == "self check")
        }
    }

    @Test func eachProblemIsReported() {
        #expect(SelfIntegrity.decide(inputs(app: .invalid("OSStatus -67061"))) == .failed([.appSignature("OSStatus -67061")]))
        #expect(SelfIntegrity.decide(inputs(filter: .invalid("x"))) == .failed([.filterSignature("x")]))
        #expect(SelfIntegrity.decide(inputs(filterTeam: "OTHERTEAM1")) == .failed([.teamMismatch(app: "TEAM123456", filter: "OTHERTEAM1")]))
        #expect(SelfIntegrity.decide(inputs(running: "0.9 (6)")) == .failed([.versionMismatch(running: "0.9 (6)", expected: "1.0 (7)")]))
    }

    @Test func onlyAVersionDifferenceWaitsForARecheck() {
        #expect(SelfIntegrity.decide(inputs(running: "0.9 (6)")).isVersionOnly)
        #expect(!SelfIntegrity.decide(inputs(app: .invalid("x"), running: "0.9 (6)")).isVersionOnly)
        #expect(!SelfIntegrity.Outcome.passed.isVersionOnly)
    }

    @Test func aFailureBecomesACriticalFindingWithAnAttackTechnique() {
        let alert = SelfIntegrity.alert(for: [.appSignature("OSStatus -1")], at: Date(timeIntervalSince1970: 5))
        #expect(alert.kind == .selfIntegrity && alert.severity == .critical)
        #expect(alert.message.contains("does not verify"))
        #expect(SecurityAlertKind.selfIntegrity.attackTechniques.map(\.id) == ["T1562.001"])
        let entry = SelfIntegrity.auditEntry(for: .failed([.appSignature("OSStatus -1")]))
        #expect(entry.event == "self check failed")
    }
}
