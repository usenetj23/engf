import Foundation
import ENGFCore

extension AppModel {
    func scheduleVerdictReevaluation() {
        guard evaluator != nil else { return }
        verdictsStale = true
        guard reevaluation == nil else { return }
        reevaluation = Task { [weak self] in
            while self?.verdictsStale == true {
                self?.verdictsStale = false
                await self?.reevaluateVerdicts()
            }
            self?.reevaluation = nil
        }
    }

    func settleVerdicts() async {
        while let pass = reevaluation { await pass.value }
    }

    func reevaluateVerdictNow(ofFlow id: String) {
        guard let flow = flows[id], flow.verdict.isReevaluable, let fresh = evaluate(flow.request),
              let restated = flow.verdict.restated(by: fresh, mode: mode) else { return }
        flows[id]?.verdict = restated
        flowChanged(id)
        refreshConnections()
    }

    func reevaluateVerdicts() async {
        guard let evaluator else { return }
        let configuration = engineConfiguration
        let now = Date()
        let flowsToCheck = flows.values.filter { $0.verdict.isReevaluable && $0.route?.kind != .blocked }
        guard !flowsToCheck.isEmpty else { return }
        let ids = flowsToCheck.map(\.id), recorded = flowsToCheck.map(\.verdict), requests = flowsToCheck.map(\.request)
        let fresh = await Task.detached(priority: .utility) {
            evaluator.evaluate(requests, configuration: configuration, now: now)
        }.value
        guard !verdictsStale else { return }
        var changed = false
        for (i, verdict) in fresh.enumerated() where i < ids.count {
            guard let restated = recorded[i].restated(by: verdict, mode: configuration.mode),
                  flows[ids[i]]?.verdict == recorded[i] else { continue }
            flows[ids[i]]?.verdict = restated
            flowChanged(ids[i])
            changed = true
        }
        if changed { refreshConnections() }
    }
}

extension Connection {
    var request: ConnectionRequest { ConnectionRequest(app: app, endpoint: endpoint, direction: direction, interface: interface) }
}
