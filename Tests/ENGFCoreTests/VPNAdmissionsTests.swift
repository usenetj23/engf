import Foundation
import Testing
@testable import ENGFCore

@Suite("Admissions through a VPN") struct VPNAdmissionsTests {
    let now = Date(timeIntervalSince1970: 1_000_000)

    @Test func theProxyTakesAnAdmissionOnce() {
        var admissions = VPNAdmissions()
        let id = UUID()
        let admitted = admissions.admit(id, at: now)
        #expect(admitted)
        admissions.letThrough(id, at: now)
        let taken = admissions.take(id)
        #expect(taken)
        let takenAgain = admissions.take(id)
        #expect(!takenAgain)
        let late = admissions.overdue(at: now.addingTimeInterval(10))
        #expect(late.isEmpty)
    }

    @Test func aFlowTheProxyNeverTookIsOverdueAfterTheGrace() {
        var admissions = VPNAdmissions()
        let id = UUID()
        _ = admissions.admit(id, at: now)
        admissions.letThrough(id, at: now)
        let early = admissions.overdue(at: now.addingTimeInterval(VPNAdmissions.grace - 0.5))
        #expect(early.isEmpty)
        let late = admissions.overdue(at: now.addingTimeInterval(VPNAdmissions.grace))
        #expect(late == [id])
        #expect(admissions.pending == 0, "overdue flows are forgotten")
    }

    @Test func aHeldFlowWaitsForItsAnswer() {
        var admissions = VPNAdmissions()
        let id = UUID()
        _ = admissions.admit(id, at: now)
        let whileHeld = admissions.overdue(at: now.addingTimeInterval(60))
        #expect(whileHeld.isEmpty, "not let through yet")
        admissions.letThrough(id, at: now.addingTimeInterval(60))
        let early = admissions.overdue(at: now.addingTimeInterval(61))
        #expect(early.isEmpty)
        let late = admissions.overdue(at: now.addingTimeInterval(62))
        #expect(late == [id])
        let unanswered = UUID()
        _ = admissions.admit(unanswered, at: now)
        _ = admissions.overdue(at: now.addingTimeInterval(VPNAdmissions.heldSeconds))
        #expect(!admissions.isAdmitted(unanswered), "an admission held too long is forgotten")
    }

    @Test func fullItAdmitsNothingMoreAndKeepsWhatIsPending() {
        var admissions = VPNAdmissions()
        let first = UUID()
        _ = admissions.admit(first, at: now)
        for _ in 1..<VPNAdmissions.capacity { _ = admissions.admit(UUID(), at: now) }
        let admittedWhenFull = admissions.admit(UUID(), at: now.addingTimeInterval(1))
        #expect(!admittedWhenFull, "full: fails closed")
        #expect(admissions.isAdmitted(first), "nothing pending is thrown away")
        let admittedAfterStale = admissions.admit(UUID(), at: now.addingTimeInterval(VPNAdmissions.heldSeconds))
        #expect(admittedAfterStale)
        #expect(admissions.pending == 1)
    }

    @Test func aDeclineIsSeenOnceAndTheOldestGivesWayWhenFull() {
        var admissions = VPNAdmissions()
        let oldest = UUID()
        admissions.noteDeclined(oldest, at: now)
        let ids = (1..<VPNAdmissions.capacity).map { _ in UUID() }
        for (offset, id) in ids.enumerated() { admissions.noteDeclined(id, at: now.addingTimeInterval(Double(offset + 1) / 10_000)) }
        let newest = UUID()
        admissions.noteDeclined(newest, at: now.addingTimeInterval(1))
        let oldestSeen = admissions.takeDecline(oldest)
        #expect(!oldestSeen)
        let newestSeen = admissions.takeDecline(newest)
        #expect(newestSeen)
        let newestSeenAgain = admissions.takeDecline(newest)
        #expect(!newestSeenAgain)
        let secondSeen = admissions.takeDecline(ids[0])
        #expect(secondSeen)
        _ = admissions.overdue(at: now.addingTimeInterval(VPNAdmissions.declinedSeconds + 2))
        #expect(admissions.isEmpty)
    }

    @Test func forgettingAClosedFlowClearsBoth() {
        var admissions = VPNAdmissions()
        let id = UUID()
        _ = admissions.admit(id, at: now)
        admissions.noteDeclined(id, at: now)
        admissions.forget(id)
        #expect(admissions.isEmpty)
    }
}
