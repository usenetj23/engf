import Foundation

public enum AuditEngine {
    private static let mostOfKind = 15, mostPlus = 15, mostMinus = 40

    public static func evaluate(alerts: [SecurityAlert], connections allConnections: [Connection], posture: AuditPosture,
                                now: Date = Date()) -> SecurityAudit {
        let connections = allConnections.filter { !AlertCalibration.isOwnTraffic($0) }
        let answer = AuditAnswer(posture, alerts, connections)
        func hosts(_ places: [Int]) -> [String] { places.map { connections[$0].endpoint.displayHost } }

        var findings = answer.kinds.sorted { $0.kind.title < $1.kind.title }.map { found in
            let factor = found.factor == 1 ? tr("1.5 (strong evidence)") : found.factor == 2 ? tr("0.5 (often benign)") : "1"
            return AuditLine(
                id: "kind-\(found.kind.rawValue)", title: found.kind.title,
                detail: found.blocked > 0 ? tr("\(found.count) findings, \(found.blocked) fully blocked") : tr("\(found.count) findings"),
                points: found.points,
                rule: tr("Critical weighs 8, warning 3, info 0, times \(factor). The share of connections that were denied counts as a plus, the rest as a minus, at most \(mostOfKind) points off and \(mostOfKind) points on per kind."),
                examples: found.examples.map { alerts[$0].entity })
        }
        let risky = hosts(answer.risky)
        if !risky.isEmpty {
            findings.append(AuditLine(
                id: "risky-countries", title: tr("High-risk countries"), detail: tr("\(risky.count) hosts"), points: -answer.riskyPoints,
                rule: tr("0.5 points off per host in a watchlist country that was allowed, at most 5. Blocked hosts, CDN cache hosts and eNGF's own tools are left out."),
                examples: Array(risky.prefix(6))))
        }
        findings.append(AuditLine(
            id: "findings-total", title: tr("Findings total"),
            detail: tr("plus \(fmt(answer.plus)) (counts \(fmt(answer.countedPlus))), minus \(fmt(answer.minus)) (counts \(fmt(answer.countedMinus)))"),
            points: answer.findingsPoints,
            rule: tr("Each kind adds at most \(mostOfKind) and takes at most \(mostOfKind). Over all kinds, plus counts at most \(mostPlus) and minus at most \(mostMinus), so blocking cannot hide a weak posture and findings cannot erase a strong one. The sums before the caps are shown first, then what counts.")))

        let counts = answer.counts
        return SecurityAudit(
            score: answer.score, postureScore: answer.postureScore, findingsScore: answer.findingsScore,
            posture: AuditPostureEngine.lines(posture, answer), findings: findings, anyServerRules: answer.openRules,
            critical: answer.critical, warning: answer.warning, blockedFindings: answer.blockedFindings, alertCounts: counts,
            highRiskHosts: risky, unresolvedHosts: hosts(answer.unresolved),
            cleartextCount: counts[.cleartext, default: 0], dnsTunnelCount: counts[.dnsTunnel, default: 0],
            threatHitCount: counts[.threatHit, default: 0],
            activeRules: posture.rules.count(where: \.isEnabled), blockedAttempts: answer.blockedAttempts,
            recommendations: answer.advice.map { recommendation($0, $1, posture) })
    }

    private static func fmt(_ x: Double) -> String { Formatting.decimal(x, digits: 1) }

    private static func recommendation(_ advice: AuditAnswer.Advice, _ level: AuditRecommendation.Level, _ p: AuditPosture) -> AuditRecommendation {
        let text = switch advice {
        case .notEnforcing: notEnforcing(p)
        case .silentAllow: tr("Connections without a rule are allowed silently: Alert or Silent Deny protects more.")
        case .incomingAllowed: tr("Incoming connections without a rule are allowed: set the incoming default to Deny.")
        case .noBlocklist: tr("No blocklist is enabled: turn on a tracker or malware list.")
        case .outdatedBlocklists: tr("\(p.staleBlocklists) subscribed blocklists are outdated: check the address in Blocklists.")
        case .openRules: tr("Some Allow rules let a whole group of programs, or a shared system helper, reach any server: narrow them to the servers they need.")
        case .unanswered: tr("\(p.unansweredAlerts) alerts wait for an answer.")
        case .cleartext: tr("Plain-text traffic on unencrypted ports: prefer HTTPS or block the destination.")
        case .dnsTunnel: tr("Possible DNS tunnelling: inspect the flagged application and consider blocking it.")
        case .threat: tr("Threat intelligence flagged hosts: add block rules for the reported addresses.")
        case .beacon: tr("Regular-interval connections (beaconing) observed: review the flagged application before trusting it.")
        case .riskyCountries: tr("Connections to high-risk countries observed: verify they match expected services.")
        case .noRules: tr("No rules configured: create one from any connection row to harden egress.")
        case .unresolved: tr("Many contacts have no resolved domain: the offline GeoIP data may be incomplete.")
        }
        return .init(level: level, text: text)
    }

    private static func notEnforcing(_ p: AuditPosture) -> String {
        if p.paused { return tr("The filter is not enforcing (paused): nothing is blocked. Turn it on first.") }
        if p.monitorOnly { return tr("The filter is not enforcing (monitoring mode): nothing is blocked. Turn it on first.") }
        return switch p.status {
        case .active, .off: tr("The filter is not enforcing (off): nothing is blocked. Turn it on first.")
        case .monitoringOnly: tr("The filter is not enforcing (monitoring): nothing is blocked. Turn it on first.")
        case .unavailable: tr("The filter is not enforcing (unavailable): nothing is blocked. Turn it on first.")
        }
    }
}
