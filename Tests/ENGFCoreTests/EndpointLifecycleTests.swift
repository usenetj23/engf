import Testing
import Foundation
@testable import ENGFCore

@Suite("Endpoint extension lifecycle")
struct EndpointLifecycleTests {
    private let monitor = CaptureAccessConfig(mode: .monitor, ownBundleID: "io.example.app")
    private let enforce = CaptureAccessConfig(mode: .enforce, ownBundleID: "io.example.app")
    private let off = CaptureAccessConfig(ownBundleID: "")
    private let running = EndpointStatus(client: .running)

    private func reports(_ effects: [EndpointLifecycle.Effect]) -> [CaptureAccessState] {
        effects.compactMap { if case .report(let state) = $0 { state } else { nil } }
    }

    private func sent(_ effects: [EndpointLifecycle.Effect]) -> [CaptureAccessConfig] {
        effects.compactMap { if case .sendPolicy(let config) = $0 { config } else { nil } }
    }

    private func offDeadline(_ effects: [EndpointLifecycle.Effect]) -> Int? {
        effects.compactMap { if case .scheduleOffDeadline(_, let generation) = $0 { generation } else { nil } }.last
    }

    private func active(_ config: CaptureAccessConfig? = nil) -> EndpointLifecycle {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(config ?? monitor))
        _ = machine.handle(.activation(.completed))
        _ = machine.handle(.registered(running))
        _ = machine.handle(.policyAnswer(.accepted))
        return machine
    }

    @Test func activationConnectsAndSendsThePolicyOnce() {
        var machine = EndpointLifecycle(unavailable: nil)
        #expect(machine.handle(.wish(monitor)) == [.report(.installing), .requestActivation])
        #expect(machine.handle(.activation(.waitingForUser)) == [.report(.needsApproval)])
        #expect(machine.handle(.activation(.completed)) == [.report(.connecting), .connect])
        let registered = machine.handle(.registered(running))
        #expect(sent(registered) == [monitor] && reports(registered) == [.active])
        #expect(registered.contains(.askStatus(after: EndpointLifecycle.pollWhileActive)))
        #expect(sent(machine.handle(.registered(running))).isEmpty)
        #expect(machine.handle(.policyAnswer(.accepted)).isEmpty)
    }

    @Test func aStartingClientIsConnectingNotAnError() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(monitor))
        _ = machine.handle(.activation(.completed))
        let effects = machine.handle(.registered(EndpointStatus(client: .starting)))
        #expect(reports(effects).isEmpty && machine.state == .connecting)
        #expect(effects.contains(.askStatus(after: EndpointLifecycle.pollWhileWaiting)))
    }

    @Test func aChangedPolicyIsSentAtOnce() {
        var machine = active()
        #expect(sent(machine.handle(.wish(enforce))) == [enforce])
        #expect(machine.handle(.wish(enforce)).isEmpty)
    }

    @Test func aRejectedPolicyIsReportedAndNotResent() {
        var machine = active()
        _ = machine.handle(.wish(enforce))
        let rejected = machine.handle(.policyAnswer(.notAuthorized))
        #expect(reports(rejected) == [.policyRejected("the change was not approved by an administrator")])
        let polled = machine.handle(.registered(running))
        #expect(sent(polled).isEmpty && reports(polled).isEmpty)
        #expect(sent(machine.handle(.wish(monitor))) == [monitor])
        #expect(reports(machine.handle(.policyAnswer(.accepted))) == [.active])
    }

    @Test func turningOffSendsOffFirstThenRemoves() {
        var machine = active(enforce)
        let effects = machine.handle(.wish(nil))
        #expect(reports(effects) == [.removing] && sent(effects) == [off])
        #expect(!effects.contains(.requestRemoval))
        #expect(machine.handle(.policyAnswer(.accepted)) == [.disconnect, .requestRemoval])
        #expect(reports(machine.handle(.removal(.completed))) == [.off])
    }

    @Test func turningOffWhenTheExtensionDoesNotAnswerStillRemoves() throws {
        var machine = active(enforce)
        _ = machine.handle(.linkLost)
        let generation = try #require(offDeadline(machine.handle(.wish(nil))))
        #expect(machine.handle(.offDeadline(generation: generation)) == [.disconnect, .requestRemoval])
    }

    @Test func aCancelledRemovalSaysWhatStillApplies() {
        var accepted = active(enforce)
        _ = accepted.handle(.wish(nil))
        _ = accepted.handle(.policyAnswer(.accepted))
        guard case .failed(let open) = reports(accepted.handle(.removal(.failed("cancelled")))).first else {
            Issue.record("no failure reported"); return
        }
        #expect(open.contains("lets every program through"))

        var refused = active(enforce)
        _ = refused.handle(.wish(nil))
        _ = refused.handle(.policyAnswer(.notAuthorized))
        guard case .failed(let stale) = reports(refused.handle(.removal(.failed("cancelled")))).first else {
            Issue.record("no failure reported"); return
        }
        #expect(stale.contains("still applies its last policy"))
    }

    @Test func turningOffDuringActivationRemovesAtOnce() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(monitor))
        _ = machine.handle(.activation(.waitingForUser))
        #expect(machine.handle(.wish(nil)) == [.report(.removing), .disconnect, .requestRemoval])
        #expect(machine.handle(.activation(.completed)).isEmpty)
        #expect(reports(machine.handle(.removal(.completed))) == [.off])
    }

    @Test func turningOnAgainDuringRemovalActivatesWhenItIsDone() {
        var machine = active()
        _ = machine.handle(.wish(nil))
        _ = machine.handle(.policyAnswer(.accepted))
        #expect(machine.handle(.wish(monitor)).isEmpty)
        #expect(machine.handle(.removal(.completed)) == [.report(.off), .report(.installing), .requestActivation])
    }

    @Test func aLostLinkBacksOffThenActivatesAgain() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(monitor))
        _ = machine.handle(.activation(.completed))
        var waits: [TimeInterval] = []
        for _ in 1..<EndpointLifecycle.connectAttempts {
            let effects = machine.handle(.linkLost)
            for case .scheduleReconnect(let wait) in effects { waits.append(wait) }
            #expect(machine.handle(.reconnectDue) == [.connect])
        }
        #expect(waits == [1, 2])
        #expect(machine.handle(.linkLost) == [.report(.installing), .requestActivation])
    }

    @Test func aLinkThatRegisteredResetsTheCount() {
        var machine = active()
        for _ in 0..<(EndpointLifecycle.connectAttempts * 2) {
            let effects = machine.handle(.linkLost)
            #expect(!effects.contains(.requestActivation))
            _ = machine.handle(.reconnectDue)
            _ = machine.handle(.registered(running))
        }
    }

    @Test func theReconnectWaitStartsOverOnceALinkWorked() {
        var machine = active()
        var waits: [TimeInterval] = []
        for _ in 0..<3 {
            for case .scheduleReconnect(let wait) in machine.handle(.linkLost) { waits.append(wait) }
            _ = machine.handle(.reconnectDue)
            _ = machine.handle(.registered(running))
        }
        #expect(waits == [1, 1, 1])
    }

    @Test func aRestartOrFailureIsReportedAsSaid() {
        var restart = EndpointLifecycle(unavailable: nil)
        _ = restart.handle(.wish(monitor))
        #expect(restart.handle(.activation(.needsRestart)) == [.report(.needsRestart)])
        var failed = EndpointLifecycle(unavailable: nil)
        _ = failed.handle(.wish(monitor))
        #expect(failed.handle(.activation(.failed("x"))) == [.report(.failed("x"))])
        var removal = active()
        _ = removal.handle(.wish(nil))
        _ = removal.handle(.policyAnswer(.accepted))
        #expect(reports(removal.handle(.removal(.needsRestart))) == [.failed("Restart your Mac to finish removing the extension")])
    }

    @Test func anUnavailableBuildNeverInstalls() {
        var machine = EndpointLifecycle(unavailable: "Not part of this build")
        #expect(machine.handle(.wish(monitor)) == [.report(.unavailable("Not part of this build"))])
        #expect(machine.handle(.wish(nil)) == [.report(.off)])
    }

    @Test func dropsAreReportedWhenTheCountGrows() {
        var machine = active()
        #expect(machine.handle(.registered(EndpointStatus(client: .running, droppedEvents: 5))).contains(.reportDropped(5)))
        #expect(!machine.handle(.registered(EndpointStatus(client: .running, droppedEvents: 5))).contains(.reportDropped(5)))
        let lossy = EndpointStatus(client: .running, droppedEvents: 5, lostEvents: 7)
        #expect(machine.handle(.registered(lossy)).contains(.reportLost(7)))
        #expect(!machine.handle(.registered(lossy)).contains(.reportLost(7)))
        #expect(machine.handle(.registered(EndpointStatus(client: .running))).contains(.reportLost(0)))
    }

    @Test func aStatusThatDoesNotDecodeIsAFailure() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(monitor))
        _ = machine.handle(.activation(.completed))
        guard case .failed = reports(machine.handle(.registered(nil))).first else { Issue.record("not a failure"); return }
    }

    private func status(_ policy: CaptureAccessConfig?) -> EndpointStatus { EndpointStatus(client: .running, policy: policy) }

    @Test func turningOffWithoutALinkConnectsWithinTheDeadlineThenWaitsForTheAnswer() throws {
        var machine = active(enforce)
        _ = machine.handle(.linkLost)
        let effects = machine.handle(.wish(nil))
        #expect(effects.contains(.connect) && sent(effects).isEmpty)
        let deadline = try #require(offDeadline(effects))
        #expect(effects.contains(.scheduleOffDeadline(after: EndpointLifecycle.offConnectWait, generation: deadline)))
        let registered = machine.handle(.registered(status(enforce)))
        #expect(sent(registered) == [off] && offDeadline(registered) == nil)
        #expect(machine.handle(.offDeadline(generation: deadline)).isEmpty)
        #expect(machine.handle(.policyAnswer(.accepted)) == [.disconnect, .requestRemoval])
    }

    @Test func offIsSkippedWhenTheExtensionAlreadyAppliesIt() {
        var machine = active(monitor)
        _ = machine.handle(.registered(status(off)))
        #expect(machine.handle(.wish(nil)) == [.report(.removing), .disconnect, .requestRemoval])
    }

    @Test func turningOnAgainBeforeTheRemovalBeganKeepsTheExtension() {
        var machine = active(enforce)
        #expect(sent(machine.handle(.wish(nil))) == [off])
        let back = machine.handle(.wish(enforce))
        #expect(sent(back) == [enforce] && !back.contains(.requestRemoval))
        #expect(!machine.handle(.policyAnswer(.accepted)).contains(.requestRemoval))
    }

    @Test func atLaunchWithOffALeftoverIsShownNotRemoved() {
        var machine = EndpointLifecycle(unavailable: nil)
        #expect(machine.handle(.wish(nil)) == [.queryInstalled])
        #expect(machine.handle(.found(installed: true, enabled: true)) == [.report(.leftInstalled(applying: false)), .connect])
        let registered = machine.handle(.registered(status(enforce)))
        #expect(sent(registered).isEmpty && !registered.contains(.requestRemoval))
        #expect(machine.state == .leftInstalled(applying: true))
        #expect(sent(machine.handle(.command(.remove))) == [off])
        #expect(machine.handle(.policyAnswer(.accepted)) == [.disconnect, .requestRemoval])
    }

    @Test func aLeftoverThatAppliesOffIsRemovedWithoutTheOffPolicy() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(nil))
        _ = machine.handle(.found(installed: true, enabled: true))
        #expect(reports(machine.handle(.registered(status(off)))).isEmpty)
        #expect(machine.state == .leftInstalled(applying: false))
        #expect(machine.handle(.command(.remove)) == [.report(.removing), .disconnect, .requestRemoval])
    }

    @Test func aDisabledLeftoverIsShownWithoutALink() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(nil))
        #expect(machine.handle(.found(installed: true, enabled: false)) == [.report(.leftInstalled(applying: false))])
    }

    @Test func aLeftoverWithoutFullDiskAccessDoesNotClaimToApplyAPolicy() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(nil))
        _ = machine.handle(.found(installed: true, enabled: true))
        _ = machine.handle(.registered(EndpointStatus(client: .needsFullDiskAccess, policy: enforce)))
        #expect(machine.state == .leftInstalled(applying: false))
        _ = machine.handle(.registered(EndpointStatus(client: .running, policy: enforce)))
        #expect(machine.state == .leftInstalled(applying: true))
    }

    @Test func atLaunchWithOffNothingInstalledStaysOff() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(nil))
        #expect(machine.handle(.found(installed: false, enabled: false)).isEmpty)
        #expect(machine.handle(.command(.remove)).isEmpty)
        #expect(machine.state == .off)
    }

    @Test func turningOnWithALeftoverActivatesAgain() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(nil))
        _ = machine.handle(.found(installed: true, enabled: true))
        #expect(machine.handle(.wish(monitor)) == [.report(.installing), .requestActivation])
    }


    @Test func aWeakerPolicyIsNotSentAgainWhenALinkOpens() {
        var machine = active(enforce)
        #expect(sent(machine.handle(.wish(monitor))) == [monitor])
        _ = machine.handle(.policyAnswer(.notAuthorized))
        _ = machine.handle(.linkLost)
        #expect(machine.handle(.reconnectDue) == [.connect])
        let registered = machine.handle(.registered(status(enforce)))
        #expect(sent(registered).isEmpty)
        guard case .policyRejected = machine.state else { Issue.record("\(machine.state)"); return }
        #expect(sent(machine.handle(.command(.apply))) == [monitor])
        #expect(reports(machine.handle(.policyAnswer(.accepted))) == [.active])
    }

    @Test func atLaunchAWeakerWishWaitsForApply() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(monitor))
        _ = machine.handle(.activation(.completed))
        let registered = machine.handle(.registered(status(enforce)))
        #expect(sent(registered).isEmpty)
        #expect(machine.state == .policyRejected(EndpointLifecycle.heldBack))
        #expect(sent(machine.handle(.registered(status(enforce)))).isEmpty)
    }

    @Test func aStricterOrEqualPolicyNeedsNoApply() {
        var stricter = EndpointLifecycle(unavailable: nil)
        _ = stricter.handle(.wish(enforce))
        _ = stricter.handle(.activation(.completed))
        #expect(sent(stricter.handle(.registered(status(monitor)))) == [enforce])

        var same = EndpointLifecycle(unavailable: nil)
        _ = same.handle(.wish(monitor))
        _ = same.handle(.activation(.completed))
        let registered = same.handle(.registered(status(monitor)))
        #expect(sent(registered).isEmpty && same.state == .active)
    }

    @Test func applyWithoutALinkDoesNothing() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(monitor))
        #expect(machine.handle(.command(.apply)).isEmpty)
    }


    @Test func aFailedRemovalAfterTurningOffCanBeRetried() {
        var machine = active(enforce)
        _ = machine.handle(.wish(nil))
        _ = machine.handle(.policyAnswer(.notAuthorized))
        _ = machine.handle(.removal(.failed("cancelled")))
        guard case .failed = machine.state else { Issue.record("\(machine.state)"); return }
        #expect(machine.state.offersRemoval && machine.policy == nil)
        let retry = machine.handle(.command(.remove))
        #expect(retry.contains(.connect) && machine.state == .removing)
        #expect(sent(machine.handle(.registered(status(enforce)))) == [off])
    }

    @Test func aFailedRemovalOfALeftoverCanBeRetried() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(nil))
        _ = machine.handle(.found(installed: true, enabled: true))
        _ = machine.handle(.registered(status(off)))
        _ = machine.handle(.command(.remove))
        _ = machine.handle(.removal(.failed("cancelled")))
        #expect(machine.state.offersRemoval)
        #expect(machine.handle(.command(.remove)).contains(.connect))
    }

    @Test func aRemovalThatNeedsARestartStaysRemovable() {
        var machine = active()
        _ = machine.handle(.wish(nil))
        _ = machine.handle(.policyAnswer(.accepted))
        _ = machine.handle(.removal(.needsRestart))
        #expect(machine.state.offersRemoval)
        #expect(!machine.handle(.command(.remove)).isEmpty)
    }


    @Test func anotherSessionsConnectionIsNotTakenOver() {
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(monitor))
        _ = machine.handle(.activation(.completed))
        let elsewhere = EndpointStatus(client: .running, policy: enforce, connectedElsewhere: true)
        #expect(machine.handle(.registered(elsewhere)) == [.report(.connectedElsewhere), .disconnect, .scheduleReconnect(after: 1)])
        #expect(machine.handle(.reconnectDue) == [.connect])
        #expect(machine.handle(.registered(elsewhere)) == [.disconnect, .scheduleReconnect(after: 2)])
        _ = machine.handle(.reconnectDue)
        #expect(machine.handle(.registered(elsewhere)).contains(.scheduleReconnect(after: 4)))
        for _ in 0..<5 {
            _ = machine.handle(.reconnectDue)
            #expect(!machine.handle(.registered(elsewhere)).contains(.requestActivation))
        }
        _ = machine.handle(.reconnectDue)
        _ = machine.handle(.registered(status(monitor)))
        #expect(machine.state == .active)
    }


    @Test func theAnswerSetsThePolicyInForce() {
        var machine = active(monitor)
        _ = machine.handle(.wish(enforce))
        _ = machine.handle(.policyAnswer(.notSaved, inForce: monitor))
        #expect(machine.inForce == monitor)
        guard case .policyRejected = machine.state else { Issue.record("\(machine.state)"); return }
        _ = machine.handle(.command(.apply))
        _ = machine.handle(.policyAnswer(.accepted, inForce: enforce))
        #expect(machine.inForce == enforce && machine.state == .active)
    }
}
