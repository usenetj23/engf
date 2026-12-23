import Foundation

public enum AuditEngine {
    public static let minFindings = -40.0, maxFindings = 15.0
    public static let kindMinimum = 15.0
    public static let kindMaximum = 15.0
    static let severityWeight: [AlertSeverity: Double] = [.critical: 8, .warning: 3, .info: 0]
    static let riskyCountryWeight = 0.5, riskyCountryMinimum = 5.0

    static let strongKinds: Set<SecurityAlertKind> = [
        .killchain, .dnsCommand, .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin, .idsMatch, .protocolMismatch,
        .selfIntegrity, .changedWhileClosed, .mcpServer, .dualUse, .bruteForce, .exfiltrationBurst, .threatHit, .dnsTunnel,
        .malwareFound, .secretReadThenConnected,
    ]
    static let weakKinds: Set<SecurityAlertKind> = [
        .mlAnomaly, .dga, .beacon, .uploadSpike, .watchlistHit, .newHost, .newCountry, .cleartext, .volumeDeviation, .flowDrift,
        .dnsLookupVolume, .connectionBurst, .connectionRate, .dataUse, .aiSpike, .shadowAI, .unattendedEgress,
        .directDNS, .appDoH, .sinkholedName, .portScan, .outboundScan, .weakTls,
    ]

    public static func kindFactor(_ kind: SecurityAlertKind) -> Double {
        strongKinds.contains(kind) ? 1.5 : weakKinds.contains(kind) ? 0.5 : 1
    }

    public static func weight(of alert: SecurityAlert) -> Double {
        (severityWeight[alert.severity] ?? 0) * kindFactor(alert.kind)
    }

    struct DeniedShares {
        private typealias Count = (total: Int, denied: Int)
        private var byApp: [String: Count] = [:]
        private var byHost: [String: Count] = [:]

        init(_ connections: [Connection]) {
            for c in connections {
                let count = max(1, c.connectionCount), denied = c.isDenied ? count : 0
                byApp[c.app.name, default: (0, 0)].total += count
                byHost[c.endpoint.displayHost, default: (0, 0)].total += count
                guard denied > 0 else { continue }
                byApp[c.app.name]?.denied += denied
                byHost[c.endpoint.displayHost]?.denied += denied
            }
        }

        func share(of alert: SecurityAlert) -> Double {
            if alert.kind == .repeatedBlock { return 1 }
            let isApp = alert.entity.hasPrefix("app:")
            let target = isApp ? String(alert.entity.dropFirst(4)) : alert.entity
            guard let count = isApp || !alert.kind.entityIsHost ? byApp[target] : byHost[target] else { return 0 }
            return Double(count.denied) / Double(count.total)
        }
    }

    public static func evaluate(alerts: [SecurityAlert], connections allConnections: [Connection], posture: AuditPosture,
                                now: Date = Date()) -> SecurityAudit {
        let connections = allConnections.filter { !AlertCalibration.isOwnTraffic($0) }
        var counts: [SecurityAlertKind: Int] = [:]
        for a in alerts { counts[a.kind, default: 0] += 1 }
        let critical = alerts.filter { $0.severity == .critical }.count
        let warning = alerts.filter { $0.severity == .warning }.count

        let risky = Set(connections.compactMap { c -> String? in
            guard let cc = c.endpoint.geo?.countryCode, SecurityAlertEngine.watchlistCountries.contains(cc),
                  c.endpoint.onLocalSubnet != true, c.endpoint.geo?.isLocal != true, !c.isDenied,
                  !SharedInfrastructure.isCloudEdgeHost(c.endpoint.host) else { return nil }
            return c.endpoint.displayHost
        }).sorted()
        let unresolved = Set(connections.compactMap { c -> String? in
            guard c.direction == .outgoing, c.endpoint.host == nil, c.endpoint.geo?.isLocal != true,
                  c.endpoint.onLocalSubnet != true, !c.endpoint.ip.isEmpty else { return nil }
            return c.endpoint.ip
        }).sorted()
        let blockedAttempts = connections.filter(\.isDenied).reduce(0) { $0 + $1.connectionCount }

        struct Tally { var minus = 0.0, plus = 0.0, count = 0, blocked = 0; var examples: [String] = [] }
        var tally: [SecurityAlertKind: Tally] = [:]
        var blockedFindings = 0
        let shares = DeniedShares(connections)
        for a in alerts {
            let w = weight(of: a)
            guard w > 0 else { continue }
            let share = shares.share(of: a)
            var t = tally[a.kind] ?? Tally()
            t.plus += w * share; t.minus += w * (1 - share); t.count += 1
            if share >= 1 { t.blocked += 1; blockedFindings += 1 }
            if t.examples.count < 6 { t.examples.append(a.entity) }
            tally[a.kind] = t
        }
        var findingLines: [AuditLine] = []
        var minus = 0.0, plus = 0.0
        for (kind, t) in tally.sorted(by: { $0.key.title < $1.key.title }) {
            let kindMinus = min(kindMinimum, t.minus), kindPlus = min(kindMaximum, t.plus)
            minus += kindMinus; plus += kindPlus
            let net = kindPlus - kindMinus
            findingLines.append(AuditLine(
                id: "kind-\(kind.rawValue)", title: kind.title,
                detail: "\(t.count) finding\(t.count == 1 ? "" : "s")" + (t.blocked > 0 ? ", \(t.blocked) fully blocked" : ""),
                points: (net * 10).rounded() / 10,
                rule: "Critical weighs 8, warning 3, info 0, times \(kindFactor(kind) == 1.5 ? "1.5 (strong evidence)" : kindFactor(kind) == 0.5 ? "0.5 (often benign)" : "1"). The share of connections that were denied counts as a plus, the rest as a minus, at most \(Int(kindMinimum)) points off and \(Int(kindMaximum)) points on per kind.",
                examples: t.examples))
        }
        if !risky.isEmpty {
            let off = min(riskyCountryMinimum, Double(risky.count) * riskyCountryWeight)
            minus += off
            findingLines.append(AuditLine(
                id: "risky-countries", title: "High-risk countries", detail: "\(risky.count) host\(risky.count == 1 ? "" : "s")", points: -off,
                rule: "0.5 points off per host in a watchlist country that was allowed, at most 5. Blocked hosts, CDN cache hosts and eNGF's own tools are left out.",
                examples: Array(risky.prefix(6))))
        }
        let countedPlus = min(maxFindings, plus), countedMinus = min(-minFindings, minus)
        let findingsScore = countedPlus - countedMinus
        findingLines.append(AuditLine(
            id: "findings-total", title: "Findings total",
            detail: "plus \(fmt(plus)) (counts \(fmt(countedPlus))), minus \(fmt(minus)) (counts \(fmt(countedMinus)))",
            points: (findingsScore * 10).rounded() / 10,
            rule: "Each kind adds at most \(Int(kindMaximum)) and takes at most \(Int(kindMinimum)). Over all kinds, plus counts at most \(Int(maxFindings)) and minus at most \(Int(-minFindings)), so blocking cannot hide a weak posture and findings cannot erase a strong one. The sums before the caps are shown first, then what counts."))

        let postureResult = AuditPostureEngine.evaluate(posture)
        let score = max(0, min(100, Int((Double(postureResult.score) + findingsScore).rounded())))

        return SecurityAudit(
            score: score, postureScore: postureResult.score, findingsScore: Int(findingsScore.rounded()),
            posture: postureResult.lines, findings: findingLines, anyServerRules: postureResult.anyServerRules,
            critical: critical, warning: warning, blockedFindings: blockedFindings, alertCounts: counts,
            highRiskHosts: risky, unresolvedHosts: Array(unresolved.prefix(50)),
            cleartextCount: counts[.cleartext, default: 0], dnsTunnelCount: counts[.dnsTunnel, default: 0],
            threatHitCount: counts[.threatHit, default: 0],
            activeRules: posture.rules.filter(\.isEnabled).count, blockedAttempts: blockedAttempts,
            recommendations: recommendations(alerts: alerts, counts: counts, risky: risky, unresolved: unresolved.count,
                                             posture: posture, anyServer: postureResult.anyServerRules))
    }

    private static func fmt(_ x: Double) -> String { String(format: "%.1f", x) }

    private static func recommendations(alerts: [SecurityAlert], counts: [SecurityAlertKind: Int], risky: [String], unresolved: Int,
                                        posture p: AuditPosture, anyServer: [AnyServerRule]) -> [AuditRecommendation] {
        var recs: [AuditRecommendation] = []
        func raised(_ kind: SecurityAlertKind) -> Bool { alerts.contains { $0.kind == kind && $0.severity >= .warning } }
        if !p.isEnforcing {
            recs.append(.init(level: .high, text: "The filter is not enforcing (\(p.paused ? "paused" : p.monitorOnly ? "monitoring mode" : p.status.shortText.lowercased())): nothing is blocked. Turn it on first."))
        } else {
            if p.mode == .silentAllow && !p.lockdown {
                recs.append(.init(level: .medium, text: "Connections without a rule are allowed silently: Alert or Silent Deny protects more."))
            }
            if p.incomingDefault == .allow && !p.lockdown {
                recs.append(.init(level: .medium, text: "Incoming connections without a rule are allowed: set the incoming default to Deny."))
            }
            if p.enabledBlocklists == 0 {
                recs.append(.init(level: .low, text: "No blocklist is enabled: turn on a tracker or malware list."))
            }
            if p.staleBlocklists > 0 {
                recs.append(.init(level: .low, text: "\(p.staleBlocklists == 1 ? "A subscribed blocklist is" : "\(p.staleBlocklists) subscribed blocklists are") outdated: check the address in Blocklists."))
            }
            if anyServer.contains(where: { $0.weight >= 6 }) {
                recs.append(.init(level: .high, text: "Some Allow rules let a whole group of programs, or a shared system helper, reach any server: narrow them to the servers they need."))
            }
            if p.unansweredAlerts >= 4 {
                recs.append(.init(level: .low, text: "\(p.unansweredAlerts) alerts wait for an answer."))
            }
        }
        if counts[.cleartext, default: 0] > 0 {
            recs.append(.init(level: .high, text: "Plain-text traffic on unencrypted ports: prefer HTTPS or block the destination."))
        }
        if counts[.dnsTunnel, default: 0] > 0 {
            recs.append(.init(level: .high, text: "Possible DNS tunnelling: inspect the flagged application and consider blocking it."))
        }
        if raised(.threatHit) {
            recs.append(.init(level: .high, text: "Threat intelligence flagged hosts: add block rules for the reported addresses."))
        }
        if raised(.beacon) {
            recs.append(.init(level: .medium, text: "Regular-interval connections (beaconing) observed: review the flagged application before trusting it."))
        }
        if !risky.isEmpty {
            recs.append(.init(level: .medium, text: "Connections to high-risk countries observed: verify they match expected services."))
        }
        if p.rules.filter(\.isEnabled).isEmpty {
            recs.append(.init(level: .low, text: "No rules configured: create one from any connection row to harden egress."))
        }
        if unresolved > 20 {
            recs.append(.init(level: .low, text: "Many contacts have no resolved domain: the offline GeoIP data may be incomplete."))
        }
        return recs
    }
}
