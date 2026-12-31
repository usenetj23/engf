import Foundation
@testable import ENGFCore

extension ReferenceFilter {

    func enforceRoute(_ answer: FilterRules.Answer, _ flow: FlowNumber, outgoing: Bool, heldAlert: Bool) -> FlowDecision {
        note(.proxyRuns, isProxyRunning.number)
        guard answer.action == .allow || answer.action == .ask else { return FlowDecision(action: answer.action) }
        note(.unguarded, flow, (!isProxyRunning && answer.isKillSwitch).number)
        if answer.goesThroughVPN, isProxyRunning, outgoing {
            let admitted = heldAlert && held[flow] == nil || admit(flow)
            return admitted ? FlowDecision(action: answer.action) : FlowDecision(action: .deny, reason: .viaVPN)
        }
        guard !isProxyRunning, outgoing, answer.isKillSwitch else { return FlowDecision(action: answer.action) }
        return FlowDecision(action: .deny, reason: .routingOff)
    }

    func decide(_ flow: FlowNumber) -> Decision {
        let currentEngine = rulesToJudge(flow)
        gap(.judging, flow)
        let f = facts(flow)
        var outgoing = !f.isIncoming
        if !outgoing, f.transport != .tcp, isReply(f) { outgoing = true }
        if outgoing { judgedOutgoing.insert(flow) } else { judgedOutgoing.remove(flow) }
        let answer = currentEngine.answer(flow, isIncoming: !outgoing)
        let verdict = enforceRoute(answer, flow, outgoing: outgoing, heldAlert: false)
        note(.judged, judged(answer, verdict.action, outgoing: outgoing))
        note(.facts, [f.transport.number, [53, 443].contains(f.port) ? f.port : 0, f.isIncoming.number, (!outgoing).number, f.hasName.number,
                      f.isAddressUnspecified.number, f.isLoopback.number, f.isSystemResolver.number, Int(f.pid), f.peer * 100_000 + f.port, f.app, f.connection])
        func asking(_ question: FilterRules.Question, _ decision: FlowDecision) -> Decision {
            if question != .none { note(.asks, (question == .newServer).number, (question == .readSecret).number) }
            return .ask(Held(pausedOnData: false, asked: decision, answer: answer, isIncoming: !outgoing, isAboutProgram: question != .none, question: question))
        }
        switch verdict.action {
        case .allow:
            guard outgoing else { return .allow }
            let question = question(flow, answer, in: currentEngine)
            return question == .none ? .allow : asking(question, verdict)
        case .deny, .pass:
            return .deny(verdict.reason)
        case .ask:
            guard hasClient else {
                note(.withoutApp, flow, answer.isAllowedWithoutApp.number)
                return answer.isAllowedWithoutApp ? .allow : .deny(.quit)
            }
            return asking(.none, verdict)
        }
    }

    func isOutgoing(_ flow: FlowNumber) -> Bool { judgedOutgoing.contains(flow) }
    static func address(_ peer: Int) -> String { "10.0.\(peer / 256 % 256).\(peer % 256)" }


    func reconsider(_ flow: FlowNumber, _ item: Held, in engine: FilterRules) -> (action: RuleAction, reason: FilterReason, isUnchanged: Bool) {
        let answer = engine.answer(flow, isIncoming: item.isIncoming)
        let verdict = enforceRoute(answer, flow, outgoing: !item.isIncoming, heldAlert: true)
        note(.reconsidered, [flow] + judged(answer, verdict.action, outgoing: !item.isIncoming))
        let goesThroughVPN = answer.goesThroughVPN && isProxyRunning && !item.isIncoming
        if !goesThroughVPN, held[flow] != nil { forgetAdmission(flow) }
        if item.isAboutProgram, verdict.action == .allow { return (.ask, .rules, true) }
        guard verdict.action == .allow, !goesThroughVPN, killSwitchHolds(flow, item, in: engine) else { return (verdict.action, verdict.reason, false) }
        return (.deny, .routeDown, false)
    }

    func killSwitchHolds(_ flow: FlowNumber, _ item: Held, in engine: FilterRules) -> Bool {
        note(.proxyRuns, isProxyRunning.number)
        note(.relays, flow, relayed.contains(flow).number)
        guard engine.hasKillSwitchRoutes, isProxyRunning, !relayed.contains(flow), !awaitsProxy(flow) else { return false }
        let shouldEnd = engine.answer(flow, isIncoming: item.isIncoming).isKillSwitch
        note(.unrelayed, flow, shouldEnd.number)
        return shouldEnd
    }

    func settle(_ flow: FlowNumber, _ item: Held, allowing: Bool, in engine: FilterRules)
        -> (decided: FlowDecision?, allow: Bool, ask: (action: RuleAction, reason: FilterReason, isUnchanged: Bool)) {
        let verdict = reconsider(flow, item, in: engine)
        guard verdict.action == .ask else { return (FlowDecision(action: verdict.action, reason: verdict.reason), verdict.action == .allow, verdict) }
        let requiresAllow = !verdict.isUnchanged && engine.answer(flow, isIncoming: item.isIncoming).requiresAllow
        return (nil, allowing && !requiresAllow, verdict)
    }
}
