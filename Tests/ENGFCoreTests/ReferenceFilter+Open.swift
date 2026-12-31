import Foundation
@testable import ENGFCore

extension ReferenceFilter {
    func isDNSLookup(_ flow: FlowNumber) -> Bool {
        DNSLookupFlow.isLookup(udp: facts(flow).transport == .udp, port: UInt16(facts(flow).port), direction: isOutgoing(flow) ? .outgoing : .incoming)
    }


    func rebuild(_ rules: FilterRules) {
        begin(.rebuild)
        engine = rules
        noteRules(rules)
        tellProxy()
        cutOpenFlows(rules)
        cutUnroutedFlows(rules)
        decideHeld(in: rules)
    }

    func enforceStrict(_ rules: FilterRules) {
        begin(.strict)
        engine = rules
        noteRules(rules)
        tellProxy()
        cutOpenFlows(rules)
        decideHeld(in: rules)
    }

    func checkSchedules(_ rules: FilterRules, schedulesMoved: Bool, timedRuleEnded: Bool, routeEnded: Bool, pauseEnded: Bool) {
        begin(.check)
        moveOn(to: rules)
        noteRules(rules)
        note(.moved, schedulesMoved.number, timedRuleEnded.number, pauseEnded.number, routeEnded.number)
        if schedulesMoved || timedRuleEnded || pauseEnded { decideHeld(in: rules) }
        guard schedulesMoved || pauseEnded || routeEnded else { return }
        tellProxy()
        cutUnroutedFlows(rules)
        guard schedulesMoved || pauseEnded else { return }
        cutOpenFlows(rules)
    }

    func cut(_ flow: FlowNumber) {
        gap(.cutting, flow)
        end(flow)
    }

    func dropUntakenAdmissions() {
        guard runsAdmissionTimer else { return }
        begin(.admissionTick)
        note(.admissionClock, Int(admissionNow * 1_000_000))
        let late = takeOverdue()
        if !hasAdmissions { runsAdmissionTimer = false }
        for flow in late {
            gap(.overdue, flow)
            note(.relays, flow, relayed.contains(flow).number)
            guard !relayed.contains(flow) else { setLate(flow, false); continue }
            end(flow)
        }
    }

    @discardableResult
    func takeVPNAdmission(_ flow: FlowNumber, relays: Bool) -> Bool {
        begin(.takes, flow)
        let mustRelay = proxyTakes(flow)
        if mustRelay || relays { relayed.insert(flow) }
        return mustRelay
    }

    @discardableResult
    func declineUnlessAdmitted(_ flow: FlowNumber) -> Bool {
        begin(.declines, flow)
        return proxyDeclines(flow)
    }

    func proxy(runs: Bool) {
        isProxyRunning = runs
        guard runs else { relayed.removeAll(); return }
        begin(.intercepts)
        cutUnroutedFlows(engine)
    }

    func proxyLetGo(_ flow: FlowNumber) { relayed.remove(flow) }

    func setEnabled(_ on: Bool) {
        begin(.enabled, on.number)
        enabled = on
        tellProxy()
    }


    func amend(filters: Bool, proxyRuns: Bool, hasClient: Bool) {
        (enabled, isProxyRunning) = (filters, proxyRuns)
        if hasClient != self.hasClient { appConnected(hasClient) }
    }
    func amend(relayed: Set<FlowNumber>) { self.relayed = relayed }
    func amend(_ change: (inout FilterRules) -> Void) { change(&engine) }

    var heldFlows: Set<FlowNumber> { Set(held.keys) }
    func takeActions() -> [FilterAction] { defer { actions.removeAll() }; return actions }
}
