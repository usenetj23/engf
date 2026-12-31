import Testing
import Foundation
@testable import ENGFCore

@Suite("Offense escalation")
struct OffenseEscalationTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func record(_ pattern: ThreatPattern, floorProtected: Bool, in ledger: inout OffenseLedger) {
        ledger.record(pattern.kind, entity: pattern.entity, first: pattern.firstSeen, last: pattern.lastSeen, isLasting: floorProtected)
    }

    func pattern(_ kind: ThreatPatternKind = .bruteForce, _ entity: String = "9.9.9.9",
                 at date: Date) -> ThreatPattern {
        ThreatPattern(kind: kind, entity: entity, detail: "test",
                      firstSeen: date, lastSeen: date, occurrences: 3)
    }

    @Test func tierCountsFreshOffenses() {
        var ledger = OffenseLedger()
        let earlier = now.addingTimeInterval(-600)
        record(pattern(.bruteForce, "9.9.9.9", at: earlier), floorProtected: false, in: &ledger)
        record(pattern(.bruteForce, "9.9.9.9", at: now), floorProtected: false, in: &ledger)
        #expect(ledger.response(to: .bruteForce, entity: "9.9.9.9", base: 900, at: now).tier == 2)
    }

    @Test func sameIncidentRecordedAgainDoesNotEscalate() {
        var ledger = OffenseLedger()
        let incident = ThreatPattern(kind: .portScan, entity: "198.51.100.7", detail: "test",
                                     firstSeen: now.addingTimeInterval(-90), lastSeen: now.addingTimeInterval(-30),
                                     occurrences: 14)
        record(incident, floorProtected: false, in: &ledger)
        record(incident, floorProtected: false, in: &ledger)
        var partial = incident
        partial.firstSeen = now.addingTimeInterval(-60)
        record(partial, floorProtected: false, in: &ledger)
        #expect(ledger.response(to: .portScan, entity: "198.51.100.7", base: 900, at: now).tier == 1)
        let next = ThreatPattern(kind: .portScan, entity: "198.51.100.7", detail: "test",
                                 firstSeen: now, lastSeen: now.addingTimeInterval(30), occurrences: 14)
        record(next, floorProtected: false, in: &ledger)
        #expect(ledger.response(to: .portScan, entity: "198.51.100.7", base: 900, at: now.addingTimeInterval(30)).tier == 2)
    }

    @Test func unknownEntityHasNoTier() {
        let ledger = OffenseLedger()
        #expect(ledger.response(to: .bruteForce, entity: "1.1.1.1", base: 900, at: now).tier == 0)
    }

    @Test func agingStepsDownNonFloorOffenses() {
        var ledger = OffenseLedger()
        let fresh = now.addingTimeInterval(-3_600)
        let aged = now.addingTimeInterval(-4 * 86_400)
        let stale = now.addingTimeInterval(-8 * 86_400)
        for (entity, at) in [("fresh.example", fresh), ("aged.example", aged), ("stale.example", stale)] {
            for i in 0..<3 {
                let incident = at.addingTimeInterval(Double(i - 2) * 300)
                record(pattern(.portScan, entity, at: incident), floorProtected: false, in: &ledger)
            }
        }
        #expect(ledger.response(to: .portScan, entity: "fresh.example", base: 900, at: now).tier == 3)
        #expect(ledger.response(to: .portScan, entity: "aged.example", base: 900, at: now).tier == 2)
        #expect(ledger.response(to: .portScan, entity: "stale.example", base: 900, at: now).tier == 0)
    }

    @Test func floorProtectedOffensesNeverStepDown() {
        var ledger = OffenseLedger()
        let aged = now.addingTimeInterval(-4 * 86_400)
        record(pattern(.bruteForce, "3.3.3.3", at: aged), floorProtected: true, in: &ledger)
        #expect(ledger.response(to: .bruteForce, entity: "3.3.3.3", base: 900, at: now).tier == 1)
        record(pattern(.bruteForce, "3.3.3.3", at: now), floorProtected: false, in: &ledger)
        #expect(ledger.response(to: .bruteForce, entity: "3.3.3.3", base: 900, at: now).tier == 2)
    }

    @Test func aBlockGrowsBetweenTwoLimits() {
        var ledger = OffenseLedger(), slack = OffenseLedger(policy: EscalationPolicy(escalationFactor: 0.5))
        func seconds(_ ledger: OffenseLedger) -> TimeInterval { ledger.response(to: .portScan, entity: "9.9.9.9", base: 900, at: now).seconds }
        #expect(seconds(ledger) == 900)
        let expected: [TimeInterval] = [900, 1_800, 3_600]
        for offense in 0..<40 {
            let incident = pattern(.portScan, at: now.addingTimeInterval(Double(offense - 40) * 300))
            record(incident, floorProtected: false, in: &ledger); record(incident, floorProtected: false, in: &slack)
            if offense < expected.count { #expect(seconds(ledger) == expected[offense]) }
        }
        #expect(seconds(ledger) == ledger.policy.maxTtlSeconds && seconds(slack) == 900)
    }

    @Test func pruneDropsExpiredOffenses() {
        var ledger = OffenseLedger()
        let old = now.addingTimeInterval(-30 * 86_400)
        record(pattern(.portScan, "4.4.4.4", at: old), floorProtected: false, in: &ledger)
        record(pattern(.portScan, "5.5.5.5", at: now), floorProtected: false, in: &ledger)
        let dropped = ledger.prune(before: now.addingTimeInterval(-86_400))
        #expect(dropped == 1)
        #expect(ledger.offenses.count == 1)
    }

    @Test func ledgerRoundTripsAndDecodesTolerantly() throws {
        var ledger = OffenseLedger()
        record(pattern(.exfiltrationBurst, "6.6.6.6", at: now), floorProtected: true, in: &ledger)
        let decoded = try OffenseLedger(saved: #require(ledger.saved))
        #expect(decoded.offenses.count == 1)
        #expect(decoded.response(to: .exfiltrationBurst, entity: "6.6.6.6", base: 900, at: now).tier == 1)

        let empty = try OffenseLedger(saved: "{}")
        #expect(empty.offenses.isEmpty)
        #expect(empty.policy.lookback == OffenseLedger().policy.lookback)
    }
}