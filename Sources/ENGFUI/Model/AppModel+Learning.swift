import Foundation
import ENGFCore

extension AppModel {
    static let suggestionLimit = 20

    public func isSuggestion(_ alert: PendingAlert) -> Bool { suggestionIDs.contains(alert.id) }

    func suggestRule(for c: Connection) {
        guard monitorOnly, settings.showAlerts, c.verdict.wouldHave == .ask, !isLateReport(c),
              c.endpoint.host != nil || !c.endpoint.isAddressUnknown else { return }
        let alert = PendingAlert(createdAt: c.lastSeen, app: c.app, endpoint: c.endpoint, direction: c.direction,
                                 interface: c.interface, pid: c.pid)
        guard !suggestedKeys.contains(alert.dedupeKey), pendingAlerts.count < Self.suggestionLimit,
              evaluate(alert.request)?.isExplicit != true else { return }
        suggestedKeys.insert(alert.dedupeKey)
        suggestionIDs.insert(alert.id)
        enqueueAlert(alert)
    }

    func held(_ alerts: [PendingAlert]) -> [PendingAlert] { alerts.filter { !suggestionIDs.contains($0.id) } }

    func dropAnsweredSuggestions() {
        for alert in pendingAlerts where isSuggestion(alert) && evaluate(alert.request)?.isExplicit == true {
            _ = alertQueue?.resolve(alert)
        }
    }

    func dropSuggestions() {
        for alert in pendingAlerts where isSuggestion(alert) { _ = alertQueue?.resolve(alert) }
        suggestedKeys = []
    }
}
