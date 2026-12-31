import Foundation
@testable import ENGFCore


extension ReferenceFilter {
    func begin(_ kind: FlowRecorder.Kind, _ values: Int...) {
        recorded?.append(.init(at: now, took: 0, event: .init(kind: kind, values: values), notes: []))
    }
    func note(_ kind: FlowRecorder.Kind, _ values: Int...) { note(kind, values) }
    func note(_ kind: FlowRecorder.Kind, _ values: [Int]) {
        guard let last = recorded?.indices.last else { return }
        recorded?[last].notes.append(.init(kind: kind, values: values))
    }
    func noteRules(_ r: FilterRules) {
        let switches = [r.filters, r.isLockdown, r.onlyMonitors, r.isPaused, r.modeAllows, r.allowUnanswered].map(\.number)
        note(.rules, switches + [Int(r.heldSeconds)] + [r.readsServerNames, r.hasRelayRules, r.hasKillSwitchRoutes, false].map(\.number))
    }
    func judged(_ answer: FilterRules.Answer, _ final: RuleAction, outgoing: Bool) -> [Int] {
        [answer.action.number, (answer.goesThroughVPN && isProxyRunning && outgoing).number, final.number, answer.isByRule.number,
         (answer.requiresAllow && answer.action == .ask).number]
    }

    func note(_ verdict: FlowVerdict) {
        switch verdict {
        case .drop: note(.verdict, FlowRecorder.dropped)
        case .peek(let inbound, let outbound): note(.verdict, FlowRecorder.peeks, inbound, outbound)
        case .allow, .pause, .pass: break
        }
    }

    func noteKept(_ flow: FlowNumber) {
        let tables = [tracked.contains(flow), openFlows.contains(flow), ledger.counts(flow, outbound: true) || ledger.counts(flow, outbound: false),
                      recentlyClosed.contains(flow), vpnAdmissions.isAdmitted(Self.key(flow)), inspecting[flow] != nil, lingering.contains(flow),
                      sniffing[flow] != nil, lookups[flow] != nil, undecided.contains(flow), dropping.contains(flow), routeNotes.contains(flow)]
        note(.kept, flow, tables.enumerated().reduce(0) { $0 | $1.element.number << $1.offset })
    }

    func values(_ message: FilterAction.Message) -> [Int] {
        func told(_ kind: FlowRecorder.Told, _ values: Int...) -> [Int] { [kind.rawValue] + values }
        return switch message {
        case .opened(let flow): told(.opened, facts(flow).connection)
        case .blocked(let flow, let reason): told(.blocked, facts(flow).connection, reason.rawValue)
        case .closed(let row): told(.closed, row)
        case .routed(let row): told(.routed, row)
        case .alert(let flow): told(.alert, FilterRecording.alert(flow))
        case .alertClosed(let flow): told(.alertClosed, FilterRecording.alert(flow))
        case .traffic(let row, let received, let sent): told(.traffic, row, Int(received), Int(sent))
        case .sample(let app, let received, let sent): told(.sample, app, Int(received), Int(sent))
        case .inspected(let row): told(.inspected, row)
        case .suspect(let flow): told(.suspect, facts(flow).connection)
        }
    }
}

extension Bool { var number: Int { self ? 1 : 0 } }
extension RuleAction { var number: Int { switch self { case .allow: 0; case .deny: 1; case .ask: 2; case .pass: 3 } } }
extension FlowFacts.Transport { var number: Int { switch self { case .tcp: 0; case .udp: 1; case .icmp: 2 } } }
