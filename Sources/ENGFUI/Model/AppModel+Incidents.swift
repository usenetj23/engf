import Foundation
import ENGFCore

extension AppModel {
    var incidents: [Incident] { IncidentBuilder.incidents(from: securityAlerts) }

    func program(of incident: Incident) -> AppIdentity? {
        guard case .program(let name) = incident.subject else { return nil }
        return connections.first { $0.app.name.caseInsensitiveCompare(name) == .orderedSame }?.app
    }

    func blockHost(of incident: Incident) {
        guard case .host(let host) = incident.subject else { return }
        blockHost(host)
    }
}
