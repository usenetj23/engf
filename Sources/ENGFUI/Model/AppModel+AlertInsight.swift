import Foundation
import ENGFCore

public struct AlertInsight {
    public var reverseName: String?
    public var owner: NetworkOwner?
    public var tracker: TrackerCatalog.Match?
    public var advice: ConnectionAdvisor.Advice
}

extension AppModel {
    public func alertInsight(for alert: PendingAlert) -> AlertInsight {
        let endpoint = alert.endpoint
        let tracker = trackerCatalog.match(host: endpoint.host)
        let verdict = threatVerdicts[endpoint.ip], threat = verdict.flatMap(SharedInfrastructure.suggestionStatus)
        let signals = ConnectionAdvisor.Signals(
            threat: threat,
            threatIsShared: verdict?.isBad == true && threat == nil,
            tracker: tracker.flatMap { $0.isListed || $0.tracker.isNeeded ? "\($0.tracker.name) (\($0.tracker.company))" : nil },
            trackerIsNeeded: tracker?.tracker.isNeeded ?? false,
            looksGenerated: endpoint.host.flatMap(DGADetector.score(host:)) != nil,
            isSigned: alert.app.signing.isVerified,
            isSuspiciousPort: alert.direction == .outgoing && SecurityAlertEngine.suspiciousPorts[endpoint.port] != nil)
        let name = endpoint.host == nil && !endpoint.isAddressUnknown ? resolvedHosts[endpoint.ip].flatMap { $0.isEmpty ? nil : $0 } : nil
        return AlertInsight(reverseName: name, owner: ownerDatabase.owner(ip: endpoint.ip), tracker: tracker,
                            advice: ConnectionAdvisor(rules: rules).advise(alert.request, signals: signals))
    }

    public func canLookUpName(for alert: PendingAlert) -> Bool {
        guard alert.endpoint.host == nil, !alert.endpoint.isAddressUnknown, resolvedHosts[alert.endpoint.ip] == nil,
              let address = IPAddress(alert.endpoint.ip) else { return false }
        return !address.isLocalNetwork && alert.endpoint.onLocalSubnet != true
    }

    public func lookUpName(for alert: PendingAlert) async {
        guard canLookUpName(for: alert) else { return }
        let ip = alert.endpoint.ip
        guard case .answered(let name) = await reverseLookup(ip) else { return }
        resolvedHosts[ip] = name ?? ""
    }

    public func prepareAlertInsight(for alert: PendingAlert) async {
        let ip = alert.endpoint.ip
        if settings.checkNewAddressesAutomatically, settings.threatIntelProvider != .none, threatVerdicts[ip] == nil, threatIntelChecks[ip] == nil,
           alert.endpoint.onLocalSubnet != true, ThreatIntelFetcher.isShareable(ip) {
            refreshThreatVerdict(forIP: ip)
        }
        if settings.resolveHostNames { await lookUpName(for: alert) }
    }
}
