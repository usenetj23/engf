import Foundation
import ENGFCore

extension AppModel {
    func noteRoute(_ outcome: RouteOutcome, forFlow original: String) {
        guard hiddenFlowIDs[original] == nil, var c = flows[original], !isHidden(c.app) else { return }
        let isNews = outcome.kind == .blocked && c.countLateRefusal()
        c.route = outcome
        if isNews {
            c.verdict.action = .deny
            noteLateRefusal(of: c)
        }
        flows[original] = c
        flowChanged(original)
        if let i = pendingLog.lastIndex(where: { $0.connectionID == original }) {
            pendingLog[i].route = outcome
            if outcome.kind == .blocked { pendingLog[i].action = .deny }
        } else {
            persist(.logRoute(outcome, appID: c.app.id, host: c.endpoint.displayHost, transport: c.endpoint.transport,
                              direction: c.direction, port: c.servicePort, since: c.firstSeen))
            logRevision &+= 1
        }
    }

    func noteLateRefusal(of c: Connection) {
        ledger.record(app: c.app, at: c.lastSeen, denied: 1)
        accumulatedRefusals[c.id, default: 0] += 1
    }
}
