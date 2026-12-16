import Testing
import Foundation
@testable import ENGFCore

@Suite("Finding review states")
struct FindingReviewTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    func finding(_ kind: SecurityAlertKind = .beacon, entity: String = "198.51.100.7", at offset: TimeInterval = 0) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: .warning, message: "m", entity: entity, appNames: ["Updater"],
                      occurredAt: t0.addingTimeInterval(offset))
    }

    @Test func everythingStartsOpen() {
        let ledger = FindingReviewLedger()
        #expect(ledger.state(of: finding()) == .open)
        #expect(!ledger.hasRecurred(finding()))
        #expect(ledger.marks.isEmpty)
    }

    @Test func setStateSticksUntilChanged() {
        var ledger = FindingReviewLedger()
        let f = finding()
        ledger.set(.reviewed, key: FindingReviewLedger.key(f), at: t0.addingTimeInterval(10))
        #expect(ledger.state(of: f) == .reviewed)
        ledger.set(.resolved, key: FindingReviewLedger.key(f), at: t0.addingTimeInterval(20))
        #expect(ledger.state(of: f) == .resolved)
        ledger.set(.open, key: FindingReviewLedger.key(f), at: t0.addingTimeInterval(30))
        #expect(ledger.state(of: f) == .open)
        #expect(ledger.marks.isEmpty)
    }

    @Test func recurrenceReopensResolved() {
        var ledger = FindingReviewLedger()
        ledger.set(.resolved, key: FindingReviewLedger.key(finding()), at: t0.addingTimeInterval(10))
        #expect(ledger.state(of: finding(at: 10)) == .resolved)
        #expect(ledger.state(of: finding(at: 11)) == .open)
        #expect(ledger.state(of: finding(entity: "other.example", at: 5)) == .open)
        #expect(ledger.state(of: finding(.dga, at: 5)) == .open)
    }

    @Test func recurrenceKeepsReviewedButShowsIt() {
        var ledger = FindingReviewLedger()
        let key = FindingReviewLedger.key(finding())
        ledger.set(.reviewed, key: key, at: t0.addingTimeInterval(10))
        #expect(!ledger.hasRecurred(finding(at: 5)))
        #expect(ledger.state(of: finding(at: 60)) == .reviewed)
        #expect(ledger.hasRecurred(finding(at: 60)))
        ledger.set(.reviewed, key: key, at: t0.addingTimeInterval(60))
        #expect(!ledger.hasRecurred(finding(at: 60)))
    }

    @Test func resolvedNeverReadsAsRecurred() {
        var ledger = FindingReviewLedger()
        ledger.set(.resolved, key: FindingReviewLedger.key(finding()), at: t0)
        #expect(!ledger.hasRecurred(finding(at: 60)))
    }

    @Test func incidentKeyIgnoresStartSoLaterIncidentsRecur() throws {
        let first = try #require(IncidentBuilder.incidents(from: [finding(at: 0)]).first)
        let later = try #require(IncidentBuilder.incidents(from: [finding(at: IncidentBuilder.defaultWindow * 3)]).first)
        #expect(first.id != later.id)
        #expect(first.reviewKey == later.reviewKey)
        #expect(first.reviewKey == "program:updater")

        var ledger = FindingReviewLedger()
        ledger.set(.resolved, key: FindingReviewLedger.key(first), at: t0.addingTimeInterval(1))
        #expect(ledger.state(of: first) == .resolved)
        #expect(ledger.state(of: later) == .open)
        #expect(ledger.state(of: finding()) == .open)
    }

    @Test func pruneDropsOldMarks() {
        var ledger = FindingReviewLedger()
        ledger.set(.reviewed, key: "finding|a", at: t0)
        ledger.set(.resolved, key: "finding|b", at: t0.addingTimeInterval(100))
        #expect(ledger.prune(before: t0.addingTimeInterval(50)) == 1)
        #expect(ledger.marks.keys.sorted() == ["finding|b"])
    }

    @Test func unreadableLedgerDecodesEmpty() throws {
        let ledger = try JSONDecoder().decode(FindingReviewLedger.self, from: Data(#"{"marks": 5}"#.utf8))
        #expect(ledger.marks.isEmpty)
        #expect(try JSONDecoder().decode(FindingReviewLedger.self, from: Data("{}".utf8)).marks.isEmpty)
    }

    @Test func storeRoundTrip() async throws {
        var ledger = FindingReviewLedger()
        ledger.set(.reviewed, key: FindingReviewLedger.key(finding()), at: t0)
        ledger.set(.resolved, key: "incident|host:198.51.100.7", at: t0.addingTimeInterval(5))
        let store = try Store(location: .memory)
        try await store.setSetting(StoreKey.findingReviews, String(decoding: try JSONEncoder().encode(ledger), as: UTF8.self))
        let raw = try #require(try await store.setting(StoreKey.findingReviews))
        let loaded = try JSONDecoder().decode(FindingReviewLedger.self, from: Data(raw.utf8))
        #expect(loaded == ledger)
        #expect(loaded.state(of: finding()) == .reviewed)
    }
}
