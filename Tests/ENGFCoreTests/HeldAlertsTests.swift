import Foundation
import Testing
@testable import ENGFCore

@Suite("Held alerts") struct HeldAlertsTests {
    @Test func onlyTheUserOpensWhatRequiresTheUserAndUnknownOriginsDecideNothing() {
        let table = HeldAlerts(capacity: 8)
        let strict = UUID(), plain = UUID()
        #expect(table.hold(strict, now: 0, wait: 120, requiresAllow: true))
        #expect(table.hold(plain, now: 0, wait: 120, requiresAllow: false))
        #expect(table.answer(strict, allow: true, origin: .user) == .allow)
        #expect(table.answer(strict, allow: true, origin: .alertsOff) == .deny)
        #expect(table.answer(plain, allow: true, origin: .firstStart) == .allow)
        #expect(table.answer(plain, allow: true, origin: nil) == .ignored)
        #expect(table.answer(UUID(), allow: true, origin: .user) == .ignored)
        #expect(AlertDecision.Origin(rawValue: "future") == nil)
    }

    @Test func theUnansweredVerdictIsReadAtExpiryAndHeldFlowsFollowNoAppAfterTheGrace() {
        let table = HeldAlerts(capacity: 8)
        let first = UUID(), second = UUID()
        _ = table.hold(first, now: 0, wait: 120, requiresAllow: false)
        #expect(table.due(now: 60, allowUnanswered: true).isEmpty)
        #expect(table.due(now: 120, allowUnanswered: true).map(\.expiry) == [.unansweredAllow])
        _ = table.hold(second, now: 200, wait: 120, requiresAllow: true)
        table.appConnected(false, now: 201)
        #expect(table.due(now: 205, allowUnanswered: true).isEmpty)
        let ended = table.due(now: 211, allowUnanswered: true)
        #expect(ended.count == 1 && ended.first?.id == second && ended.first?.expiry == .noAppDeny)
        #expect(table.count == 0)
    }

    @Test func aFullTableHoldsNothingAndTheSuspectGoesWithItsAlert() {
        let table = HeldAlerts(capacity: 1)
        let alert = UUID(), suspect = UUID()
        #expect(table.hold(alert, now: 0, wait: 120, requiresAllow: false, suspect: suspect))
        #expect(!table.hold(UUID(), now: 0, wait: 120, requiresAllow: false))
        #expect(table.suspect(of: alert) == suspect)
        #expect(table.release(alert))
        #expect(table.suspect(of: alert) == nil)
        #expect(!table.release(alert))
    }

    @Test func manyDueFlowsAreAllReturned() {
        let table = HeldAlerts(capacity: 2_000)
        for _ in 0..<600 { _ = table.hold(UUID(), now: 0, wait: 1, requiresAllow: false) }
        #expect(table.due(now: 2, allowUnanswered: false).count == 600)
    }
}
