import Foundation
import ENGFCore

extension AppModel {
    func noteRoute(_ outcome: RouteOutcome, forFlow original: String) {
        guard hiddenFlowIDs[original] == nil, var c = flows[original], !isHidden(c.app) else { return }
        let listed = c.lastSeen
        c.route = outcome
        if outcome.kind == .blocked, c.verdict.action != .deny {
            c.verdict.action = .deny
            ledger.record(app: c.app, at: c.lastSeen, denied: 1)
        }
        flows[original] = c
        flowChanged(original, listedAt: listed)
        if let i = pendingLog.lastIndex(where: { $0.connectionID == original }) {
            pendingLog[i].route = outcome
            if outcome.kind == .blocked { pendingLog[i].action = .deny }
        } else {
            persist(.logRoute(outcome, appID: c.app.id, host: c.endpoint.displayHost, transport: c.endpoint.transport,
                              direction: c.direction, port: c.servicePort, since: c.firstSeen))
            logRevision &+= 1
        }
    }
}
