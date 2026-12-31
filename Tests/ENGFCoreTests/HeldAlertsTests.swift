import Foundation
import NetworkExtension
import Synchronization
import Testing
@testable import ENGFCore

@Suite("Held alerts") struct HeldAlertsTests {
    typealias Flows = OpenFlows<Int, String>

    private func hold(_ flows: Flows, _ alert: UUID = UUID(), now: TimeInterval = 0, wait: TimeInterval = 120, requiresAllow: Bool = false, suspect: UUID? = nil) -> UUID? {
        let id = UUID()
        flows.judge(id)
        return flows.hold(alert, of: id, "", now: now, wait: wait, requiresAllow: requiresAllow, suspect: suspect) == .held ? alert : nil
    }

    @Test func onlyTheUserOpensWhatRequiresTheUserAndUnknownOriginsDecideNothing() throws {
        let flows = Flows()
        func answer(requiresAllow: Bool, _ origin: AlertDecision.Origin?) throws -> HeldAlerts.Answer {
            let alert = try #require(hold(flows, requiresAllow: requiresAllow)), answer = flows.answer(alert, allow: true, origin: origin)
            #expect(flows.answer(alert, allow: false, origin: .user) == (answer == .ignored ? .deny : .ignored))
            return answer
        }
        #expect(try answer(requiresAllow: true, .user) == .allow)
        for origin in [AlertDecision.Origin.alertsOff, .queueFull, .firstStart, .watched] {
            #expect(try answer(requiresAllow: false, origin) == .allow && answer(requiresAllow: true, origin) == .deny)
        }
        #expect(try answer(requiresAllow: false, nil) == .ignored)
        #expect(flows.answer(UUID(), allow: true, origin: .user) == .ignored)
        #expect(AlertDecision.Origin(rawValue: "future") == nil)
    }

    @Test func theUnansweredVerdictIsReadAtExpiryAndHeldFlowsFollowNoAppAfterTheGrace() throws {
        let flows = Flows()
        let first = try #require(hold(flows))
        #expect(flows.due(now: 60, allowUnanswered: true).isEmpty)
        #expect(flows.due(now: 120, allowUnanswered: true).map(\.expiry) == [.unansweredAllow])
        #expect(flows.due(now: 121, allowUnanswered: true).isEmpty && flows.sizes.held == 1 && flows.release(first) && !flows.release(first))
        let second = try #require(hold(flows, now: 200, requiresAllow: true))
        flows.appConnected(false, now: 201)
        #expect(flows.due(now: 205, allowUnanswered: true).isEmpty)
        let ended = flows.due(now: 211, allowUnanswered: true)
        #expect(ended.count == 1 && ended.first?.alert == second && ended.first?.expiry == .noAppDeny)
        #expect(flows.release(second) && flows.sizes.held == 0 && flows.allWaiting.isEmpty)
    }

    @Test func aFullTableHoldsNothingAndTheSuspectGoesWithItsAlert() throws {
        let flows = Flows(held: 1), suspect = UUID(), other = UUID()
        let alert = try #require(hold(flows, suspect: suspect))
        flows.judge(other)
        #expect(flows.hold(UUID(), of: other, "", now: 0, wait: 120, requiresAllow: false) == .full && flows.allWaiting.count == 1)
        #expect(flows.suspect(of: alert) == suspect)
        #expect(flows.release(alert) && flows.suspect(of: alert) == nil && flows.waiting(alert) == nil)
        let plain = try #require(hold(flows))
        #expect(flows.suspect(of: plain) == nil)
    }

    @Test func aFlowJudgedByOtherRulesIsNotHeld() {
        let flows = Flows(), id = UUID()
        flows.judge(id)
        flows.rulesChanged()
        #expect(flows.hold(UUID(), of: id, "", now: 0, wait: 120, requiresAllow: false) == .stale && flows.allWaiting.isEmpty)
    }

    @Test func manyDueFlowsAreAllReturned() {
        let flows = Flows(held: 2_000)
        for _ in 0..<600 { _ = hold(flows, wait: 1) }
        #expect(Set(flows.due(now: 2, allowUnanswered: false).map(\.alert)).count == 600 && flows.unreturned(now: 5).count == 600)
    }

    @Test func whatEndsTheWaitIsKeptUntilTheCallbackReturned() throws {
        let flows = Flows(), alert = try #require(hold(flows))
        #expect(flows.end(alert) { $0 = "allow" } == nil && flows.end(alert) { $0 = "deny" } == nil)
        #expect(flows.answer(alert, allow: true, origin: .user) == .ignored && flows.lookThroughWaiting().isEmpty && flows.due(now: 500, allowUnanswered: true).isEmpty)
        #expect(flows.returned(alert) == "allow" && flows.returned(alert) == nil)
        #expect(flows.end(alert) { $0 = "late" } == "allow" && flows.release(alert) && flows.end(alert) { $0 = "late" } == nil)
        let next = try #require(hold(flows))
        #expect(flows.returned(next) == nil && flows.lookThroughWaiting().map(\.alert) == [next] && flows.end(next) { $0 = "kept" } == "")
        #expect(flows.unreturned(now: 5).isEmpty && flows.returned(UUID()) == nil)
    }

    @Test func aLookThroughTheHeldFlowsMarksTheChange() {
        let flows = Flows(), id = UUID()
        flows.judge(id)
        #expect(flows.lookThroughWaiting().isEmpty)
        #expect(flows.hold(UUID(), of: id, "", now: 0, wait: 120, requiresAllow: false) == .stale)
    }
}

@Suite("The end of a callback") struct CallbackEndTests {
    private final class Callback: NSObject, Sendable {
        let isOver = Mutex(false)
        @objc dynamic func newFlow() -> NEFilterNewFlowVerdict { watched(.pause()) }
        @objc dynamic func data() -> NEFilterDataVerdict {
            let verdict: NEFilterDataVerdict = watched(.pause())
            (verdict.shouldReport, verdict.statisticsReportFrequency) = (true, .medium)
            return verdict
        }
        private func watched<T: NEFilterVerdict>(_ pause: T) -> T { CallbackEnd.watch(pause) { [self] in isOver.withLock { $0 = true } } }
    }

    @Test func itIsOverOnceTheVerdictWasReadAndNotBefore() {
        let pauses: [NEFilterVerdict] = [NEFilterNewFlowVerdict.pause(), NEFilterNewFlowVerdict.pause(), NEFilterDataVerdict.pause(), NEFilterDataVerdict.pause()]
        #expect(Set(pauses.map(ObjectIdentifier.init)).count == 4)
        for call in [{ $0.newFlow() }, { $0.data() }] as [(Callback) -> NEFilterVerdict] {
            let callback = Callback()
            autoreleasepool {
                let verdict = call(callback)
                #expect(withExtendedLifetime(verdict) { !callback.isOver.withLock { $0 } })
            }
            #expect(callback.isOver.withLock { $0 })
        }
    }

    @Test func aVerdictThatIsKeptIsNotOver() {
        let callback = Callback()
        var kept: NEFilterVerdict? = autoreleasepool { callback.data() }
        #expect(kept != nil && !callback.isOver.withLock { $0 })
        autoreleasepool { kept = nil }
        #expect(callback.isOver.withLock { $0 })
    }
}
