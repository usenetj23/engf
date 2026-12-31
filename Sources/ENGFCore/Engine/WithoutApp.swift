import ENGFRust
import Foundation

extension RuleEngine {
    public func withoutApp(_ verdict: Verdict, app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection, wasHeld: Bool = false,
                           ownTeamID: String? = OwnSignature.teamID) -> Verdict {
        guard verdict.action == .ask else { return verdict }
        var address = endpoint.ip
        let answer = address.withUTF8 {
            engf_held_alerts_without_app(requiresAllow(verdict), configuration.deniesWithoutApp, $0.baseAddress, $0.count, direction == .outgoing,
                                         DNSLookupFlow.isSystemResolver(app), SharedInfrastructure.isOwnTraffic(app, ownTeamID: ownTeamID))
        }
        return switch answer {
        case 0: Verdict(action: .allow, source: .modeDefault(configuration.mode), reason: wasHeld ? VerdictReason.quitAllowed : VerdictReason.closedAllowed)
        case 1: Verdict(action: .deny, source: verdict.source, reason: wasHeld ? VerdictReason.quitDenied : "\(verdict.reason). \(VerdictReason.closedAsked)")
        default: Verdict(action: .deny, source: verdict.source, reason: VerdictReason.closedDenied)
        }
    }
}
