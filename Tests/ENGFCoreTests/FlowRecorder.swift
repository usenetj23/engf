@testable import ENGFCore

enum FlowRecorder {
    enum Kind: String {
        case open, outbound, inbound, report, answer, returned, heldTick, admissionTick, rebuild, strict, check, app, takes, declines, route, intercepts, enabled, started
        case began, rules, moved, facts, judged, reconsidered, withoutApp, asks, suspect, unaddressed, mayInspect, inspected, named, nameDenied, name
        case query, reply, proxyRuns, relays, unguarded, unrelayed, applies, clock, admissionClock
        case waits, readsName, inspects, counts, rest, learnt, tracked, held, finished, cut, tell, verdict, resume, proxyTold, kept, acknowledged
    }

    static let dropped = 1, peeks = 3

    enum Told: Int { case opened = 1, blocked, closed, routed, alert, alertClosed, traffic, sample, inspected, suspect }
}

extension OpenFlows.Step {
    var recorded: Int {
        switch self {
        case .pass(let bytes): bytes
        case .letGo: -1
        case .drop: -2
        }
    }
}
