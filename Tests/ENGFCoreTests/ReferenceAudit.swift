import Foundation
@testable import ENGFCore


enum ReferenceAuditPosture {
    static let maxPoints = 85.0
    static let filterPoints = 30.0, modePoints = 15.0, incomingPoints = 10.0, blocklistPoints = 8.0
    static let lockPoints = 3.0, anyServerPoints = 14.0, unansweredPoints = 5.0
    static let exposureScale = 20.0

    static let sharedSystemHelpers: Set<String> = [
        "com.apple.WebKit.Networking", "com.apple.WebKit.WebContent", "com.apple.WebKit.GPU",
        "com.apple.nsurlsessiond", "com.apple.cloudd", "com.apple.CFNetwork.AuthBrokerAgent",
    ]
    static let sharedSystemHelperPaths: Set<String> = ["/usr/libexec/nsurlsessiond"]

    static func isSharedSystemHelper(_ app: AppIdentity) -> Bool {
        guard app.signing.kind == .appleSystem else { return false }
        return app.bundleID.map(sharedSystemHelpers.contains) == true || sharedSystemHelperPaths.contains(app.path)
    }
    static let scriptableToolPrefixes = ["/bin/", "/usr/bin/", "/usr/local/", "/opt/", "/Library/Frameworks/", "/Users/"]

    static func isOrdinaryWebClient(_ ref: AppRef) -> Bool {
        if let id = ref.bundleID, sharedSystemHelpers.contains(id) { return false }
        if let path = ref.path {
            if sharedSystemHelperPaths.contains(path) { return false }
            if ref.bundleID == nil, scriptableToolPrefixes.contains(where: path.hasPrefix) { return false }
        }
        return ref.bundleID != nil || ref.path != nil
    }

    static func evaluate(_ p: AuditPosture) -> (lines: [AuditLine], score: Int, anyServerRules: [AnyServerRule]) {
        let on = p.isEnforcing
        let off = " " + tr("Not in effect while the filter is not enforcing.")
        var lines: [AuditLine] = []

        lines.append(AuditLine(
            id: "filter", title: tr("Filter"),
            detail: p.paused ? tr("\(p.status.shortText), paused") : p.monitorOnly ? tr("\(p.status.shortText), monitoring only") : p.status.shortText,
            points: on ? filterPoints : 0, maxPoints: filterPoints,
            rule: tr("30 points when the filter is active, not paused and not in monitoring mode. Without it nothing is blocked and no other line counts.")))

        let modeEarned = !on ? 0 : (p.lockdown || p.mode == .silentDeny) ? modePoints : p.mode == .alert ? 12 : 0
        lines.append(AuditLine(
            id: "mode", title: tr("Connections without a rule"), detail: p.lockdown ? tr("Lockdown") : p.mode.title,
            points: modeEarned, maxPoints: modePoints,
            rule: tr("15 points for Silent Deny or Lockdown, 12 for Alert (a program waits for your answer), 0 for Silent Allow.") + off))

        lines.append(AuditLine(
            id: "incoming", title: tr("Incoming connections"), detail: p.lockdown ? tr("Lockdown") : p.incomingDefault.title,
            points: on && (p.lockdown || p.incomingDefault == .deny) ? incomingPoints : 0, maxPoints: incomingPoints,
            rule: tr("10 points when incoming connections no rule decides are denied (or Lockdown is on). The local network is handled by its own setting.") + off))

        let stale = p.staleBlocklists
        lines.append(AuditLine(
            id: "blocklists", title: tr("Blocklists"),
            detail: stale > 0 ? tr("\(p.enabledBlocklists) enabled, \(stale) outdated") : tr("\(p.enabledBlocklists) enabled"),
            points: on ? blocklistPoints(p) : 0, maxPoints: blocklistPoints,
            rule: tr("5 points for one or two enabled blocklists, 8 for three or more. An outdated subscription (its last download failed, or it was not checked for twice its interval and at least 14 days) counts half: the points are multiplied by the share of lists, an outdated one counting half, and rounded.") + off,
            examples: Array(p.staleBlocklistNames.prefix(8))))

        lines.append(AuditLine(
            id: "lock", title: tr("Settings lock"), detail: p.settingsLocked ? tr("On") : tr("Off"),
            points: on && p.settingsLocked ? lockPoints : 0, maxPoints: lockPoints,
            rule: tr("3 points when changing settings needs authentication.") + off))

        let exposure = anyServerExposure(p.rules)
        let exposureTotal = exposure.reduce(0) { $0 + $1.weight }
        let anyEarned = on ? (anyServerPoints * exp(-exposureTotal / exposureScale)).rounded() : 0
        lines.append(AuditLine(
            id: "anyServer", title: tr("Rules allowing any server"), detail: tr("\(exposure.count) rules"),
            points: anyEarned, maxPoints: anyServerPoints,
            rule: tr("14 points times e to the power of minus the exposure divided by 20. Each enabled Allow rule for any server adds: 3 for any port, 1.5 for a port other than 80 and 443, 0.5 for 80 or 443, nothing for one app or macOS daemon on 80 or 443 (a command-line tool such as curl, or a shared system helper such as WebKit Networking, still counts); times 2 for a shared system helper on other ports or macOS background services, times 2 for a developer, a group or a tag of programs, times 3 for every program.") + off,
            examples: exposure.prefix(8).map(\.title)))

        let waiting = p.unansweredAlerts
        let waitingPoints = !on ? 0.0 : waiting == 0 ? unansweredPoints : waiting <= 3 ? 3 : waiting <= 9 ? 1 : 0
        lines.append(AuditLine(
            id: "unanswered", title: tr("Unanswered alerts"), detail: "\(waiting)", points: waitingPoints, maxPoints: unansweredPoints,
            rule: tr("5 points with no alert waiting, 3 for one to three, 1 for four to nine, 0 for ten or more.") + off))

        lines += infoLines(p)

        let score = Int(lines.reduce(0) { $0 + $1.points })
        return (lines, score, exposure)
    }

    static let rulesToReviewID = "rulesToReview"
    static let localNameSuffixes = [".local", ".lan", ".home.arpa", ".internal", ".localhost", ".localdomain",
                                    ".corp", ".home", ".intranet"]

    static func isPublicSyslogHost(_ host: String) -> Bool {
        let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if let parsed = IPAddress(bare) {
            let address = ipv4Unmapped(parsed)
            let shared = address.isIPv4 && address.bytes[0] == 100 && (address.bytes[1] & 0xc0) == 64
            return !(address.isLocalNetwork || shared)
        }
        let name = bare.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard name.contains("."), name != "localhost" else { return false }
        return !localNameSuffixes.contains { name.hasSuffix($0) }
    }

    static func ipv4Unmapped(_ address: IPAddress) -> IPAddress {
        let prefix = [UInt8](repeating: 0, count: 10) + [0xff, 0xff]
        guard address.isIPv6, Array(address.bytes.prefix(12)) == prefix else { return address }
        return IPAddress(rawBytes: Array(address.bytes.suffix(4)))
    }

    static func infoLines(_ p: AuditPosture) -> [AuditLine] {
        var lines: [AuditLine] = []
        if let dns = p.dnsProtection {
            lines.append(AuditLine(
                id: "dnsProtection", title: tr("DNS Protection"), detail: dns.detail, points: 0, maxPoints: 0,
                rule: tr("Information, no points, shown while DNS Protection is turned on. Bypassed when the system's lookups do not reach it (iCloud Private Relay, a DNS profile or a VPN with its own DNS), or when a program or a browser looked names up over its own DNS over HTTPS in the last 24 hours, even one whose finding is ignored. On when none of that was seen; lookups that left no traffic cannot be seen. Not running when eNGF does not answer the system's lookups."),
                examples: dns.names))
        }
        let review = p.ruleReview
        if review.rules > 0 {
            lines.append(AuditLine(
                id: rulesToReviewID, title: tr("Rules to review"), detail: tr("\(review.rules) rules"),
                points: 0, maxPoints: 0,
                rule: tr("Information, no points: rules the last Tidy Up analysis suggests to delete, turn off or check (redundant, never reached, unused, the app is missing or changed, no identity check, a needless priority)."),
                examples: review.findings))
        }
        if let host = p.syslogHost, p.syslogTransport != .tls, isPublicSyslogHost(host) {
            lines.append(AuditLine(
                id: "syslogPlain", title: tr("Syslog without encryption"), detail: tr("\(p.syslogTransport.title) to \(host)"),
                points: 0, maxPoints: 0,
                rule: tr("Information, no points: findings and connections go to a syslog server outside the local network over UDP or TCP, so anyone on the way can read them. TLS encrypts them. Shared addresses (100.64.0.0/10, carrier NAT and tunnels such as Tailscale) count as local. A name counts as outside unless it has no dot or ends in .local, .lan, .home.arpa, .internal, .localhost, .localdomain, .corp, .home or .intranet.")))
        }
        return lines
    }

    static func blocklistPoints(_ p: AuditPosture) -> Double {
        let enabled = p.enabledBlocklists
        guard enabled > 0 else { return 0 }
        let full = enabled >= 3 ? blocklistPoints : 5
        let share = (Double((p.enabledBlocklists - p.staleBlocklists)) + Double(p.staleBlocklists) / 2) / Double(enabled)
        return (full * share).rounded()
    }

    static func anyServerExposure(_ rules: [Rule]) -> [AnyServerRule] {
        rules.compactMap { rule -> AnyServerRule? in
            guard rule.isEnabled, rule.action == .allow, rule.exceptionForBlocklistID == nil, rule.condition.server == .any else { return nil }
            var weight: Double
            var reasons: [String] = []
            switch rule.condition.port {
            case .any: weight = 3; reasons.append(tr("any port"))
            case .single(let port) where port == 80 || port == 443: weight = 0.5; reasons.append(tr("web port"))
            default: weight = 1.5; reasons.append(tr("a port other than 80 and 443"))
            }
            switch rule.condition.app {
            case .any: weight *= 3; reasons.append(tr("every program"))
            case .appleServices: weight *= 2; reasons.append(tr("macOS background services"))
            case .group, .tag, .developer: weight *= 2; reasons.append(tr("several programs"))
            case .app(let ref):
                let webPort = weight == 0.5
                if webPort, isOrdinaryWebClient(ref) { return nil }
                let shared = ref.bundleID.map(sharedSystemHelpers.contains) == true || ref.path.map(sharedSystemHelperPaths.contains) == true
                if shared {
                    if !webPort { weight *= 2 }
                    reasons.append(tr("shared system helper"))
                } else if webPort {
                    reasons.append(tr("command-line tool any script can use"))
                }
            }
            return AnyServerRule(id: rule.id, title: rule.title(), weight: weight, reason: reasons.joined(separator: ", "))
        }.sorted { ($0.weight, $1.title) > ($1.weight, $0.title) }
    }
}

enum ReferenceAudit {
    static let minFindings = -40.0, maxFindings = 15.0
    static let kindMinimum = 15.0
    static let kindMaximum = 15.0
    static let severityWeight: [AlertSeverity: Double] = [.critical: 8, .warning: 3, .info: 0]
    static let riskyCountryWeight = 0.5, riskyCountryMinimum = 5.0

    static let strongKinds: Set<SecurityAlertKind> = [
        .killchain, .dnsCommand, .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin, .idsMatch, .protocolMismatch,
        .selfIntegrity, .changedWhileClosed, .mcpServer, .dualUse, .bruteForce, .exfiltrationBurst, .threatHit, .dnsTunnel,
        .malwareFound, .secretReadThenConnected,
    ]
    static let weakKinds: Set<SecurityAlertKind> = [
        .mlAnomaly, .dga, .beacon, .uploadSpike, .watchlistHit, .newHost, .newCountry, .cleartext, .volumeDeviation, .flowDrift,
        .dnsLookupVolume, .connectionBurst, .connectionRate, .dataUse, .unusualUpload, .newListeningPort, .industrialProtocol, .aiSpike, .shadowAI, .unattendedEgress,
        .directDNS, .appDoH, .sinkholedName, .portScan, .outboundScan, .weakTls,
    ]

    static func kindFactor(_ kind: SecurityAlertKind) -> Double {
        strongKinds.contains(kind) ? 1.5 : weakKinds.contains(kind) ? 0.5 : 1
    }

    static func weight(of alert: SecurityAlert) -> Double {
        (severityWeight[alert.severity] ?? 0) * kindFactor(alert.kind)
    }

    struct DeniedShares {
        private typealias Count = (total: Int, denied: Int)
        private var byApp: [String: Count] = [:]
        private var byHost: [String: Count] = [:]

        init(_ connections: [Connection]) {
            for c in connections {
                let count = max(1, c.connectionCount), denied = c.attemptsRefused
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

    static func evaluate(alerts: [SecurityAlert], connections allConnections: [Connection], posture: AuditPosture,
                                now: Date = Date()) -> SecurityAudit {
        let connections = allConnections.filter { !AlertCalibration.isOwnTraffic($0) }
        var counts: [SecurityAlertKind: Int] = [:]
        for a in alerts { counts[a.kind, default: 0] += 1 }
        let critical = alerts.filter { $0.severity == .critical }.count
        let warning = alerts.filter { $0.severity == .warning }.count

        let risky = Set(connections.compactMap { c -> String? in
            guard let cc = c.endpoint.geo?.countryCode, SecurityAlertEngine.watchlistCountries.contains(cc),
                  c.endpoint.onLocalSubnet != true, c.endpoint.geo?.isLocal != true, c.attemptsLetThrough > 0,
                  !SharedInfrastructure.isCloudEdgeHost(c.endpoint.host) else { return nil }
            return c.endpoint.displayHost
        }).sorted()
        let unresolved = Set(connections.compactMap { c -> String? in
            guard c.direction == .outgoing, c.endpoint.host == nil, c.endpoint.geo?.isLocal != true,
                  c.endpoint.onLocalSubnet != true, !c.endpoint.ip.isEmpty else { return nil }
            return c.endpoint.ip
        }).sorted()
        let blockedAttempts = connections.reduce(0) { $0 + $1.attemptsRefused }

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
            let factor = kindFactor(kind) == 1.5 ? tr("1.5 (strong evidence)") : kindFactor(kind) == 0.5 ? tr("0.5 (often benign)") : "1"
            findingLines.append(AuditLine(
                id: "kind-\(kind.rawValue)", title: kind.title,
                detail: t.blocked > 0 ? tr("\(t.count) findings, \(t.blocked) fully blocked") : tr("\(t.count) findings"),
                points: (net * 10).rounded() / 10,
                rule: tr("Critical weighs 8, warning 3, info 0, times \(factor). The share of connections that were denied counts as a plus, the rest as a minus, at most \(Int(kindMinimum)) points off and \(Int(kindMaximum)) points on per kind."),
                examples: t.examples))
        }
        if !risky.isEmpty {
            let off = min(riskyCountryMinimum, Double(risky.count) * riskyCountryWeight)
            minus += off
            findingLines.append(AuditLine(
                id: "risky-countries", title: tr("High-risk countries"), detail: tr("\(risky.count) hosts"), points: -off,
                rule: tr("0.5 points off per host in a watchlist country that was allowed, at most 5. Blocked hosts, CDN cache hosts and eNGF's own tools are left out."),
                examples: Array(risky.prefix(6))))
        }
        let countedPlus = min(maxFindings, plus), countedMinus = min(-minFindings, minus)
        let findingsScore = countedPlus - countedMinus
        findingLines.append(AuditLine(
            id: "findings-total", title: tr("Findings total"),
            detail: tr("plus \(fmt(plus)) (counts \(fmt(countedPlus))), minus \(fmt(minus)) (counts \(fmt(countedMinus)))"),
            points: (findingsScore * 10).rounded() / 10,
            rule: tr("Each kind adds at most \(Int(kindMaximum)) and takes at most \(Int(kindMinimum)). Over all kinds, plus counts at most \(Int(maxFindings)) and minus at most \(Int(-minFindings)), so blocking cannot hide a weak posture and findings cannot erase a strong one. The sums before the caps are shown first, then what counts.")))

        let postureResult = ReferenceAuditPosture.evaluate(posture)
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

    private static func fmt(_ x: Double) -> String { Formatting.decimal(x, digits: 1) }

    private static func recommendations(alerts: [SecurityAlert], counts: [SecurityAlertKind: Int], risky: [String], unresolved: Int,
                                        posture p: AuditPosture, anyServer: [AnyServerRule]) -> [AuditRecommendation] {
        var recs: [AuditRecommendation] = []
        func raised(_ kind: SecurityAlertKind) -> Bool { alerts.contains { $0.kind == kind && $0.severity >= .warning } }
        if !p.isEnforcing {
            let text = if p.paused {
                tr("The filter is not enforcing (paused): nothing is blocked. Turn it on first.")
            } else if p.monitorOnly {
                tr("The filter is not enforcing (monitoring mode): nothing is blocked. Turn it on first.")
            } else {
                switch p.status {
                case .active, .off: tr("The filter is not enforcing (off): nothing is blocked. Turn it on first.")
                case .monitoringOnly: tr("The filter is not enforcing (monitoring): nothing is blocked. Turn it on first.")
                case .unavailable: tr("The filter is not enforcing (unavailable): nothing is blocked. Turn it on first.")
                }
            }
            recs.append(.init(level: .high, text: text))
        } else {
            if p.mode == .silentAllow && !p.lockdown {
                recs.append(.init(level: .medium, text: tr("Connections without a rule are allowed silently: Alert or Silent Deny protects more.")))
            }
            if p.incomingDefault == .allow && !p.lockdown {
                recs.append(.init(level: .medium, text: tr("Incoming connections without a rule are allowed: set the incoming default to Deny.")))
            }
            if p.enabledBlocklists == 0 {
                recs.append(.init(level: .low, text: tr("No blocklist is enabled: turn on a tracker or malware list.")))
            }
            if p.staleBlocklists > 0 {
                recs.append(.init(level: .low, text: tr("\(p.staleBlocklists) subscribed blocklists are outdated: check the address in Blocklists.")))
            }
            if anyServer.contains(where: { $0.weight >= 6 }) {
                recs.append(.init(level: .high, text: tr("Some Allow rules let a whole group of programs, or a shared system helper, reach any server: narrow them to the servers they need.")))
            }
            if p.unansweredAlerts >= 4 {
                recs.append(.init(level: .low, text: tr("\(p.unansweredAlerts) alerts wait for an answer.")))
            }
        }
        if counts[.cleartext, default: 0] > 0 {
            recs.append(.init(level: .high, text: tr("Plain-text traffic on unencrypted ports: prefer HTTPS or block the destination.")))
        }
        if counts[.dnsTunnel, default: 0] > 0 {
            recs.append(.init(level: .high, text: tr("Possible DNS tunnelling: inspect the flagged application and consider blocking it.")))
        }
        if raised(.threatHit) {
            recs.append(.init(level: .high, text: tr("Threat intelligence flagged hosts: add block rules for the reported addresses.")))
        }
        if raised(.beacon) {
            recs.append(.init(level: .medium, text: tr("Regular-interval connections (beaconing) observed: review the flagged application before trusting it.")))
        }
        if !risky.isEmpty {
            recs.append(.init(level: .medium, text: tr("Connections to high-risk countries observed: verify they match expected services.")))
        }
        if p.rules.filter(\.isEnabled).isEmpty {
            recs.append(.init(level: .low, text: tr("No rules configured: create one from any connection row to harden egress.")))
        }
        if unresolved > 20 {
            recs.append(.init(level: .low, text: tr("Many contacts have no resolved domain: the offline GeoIP data may be incomplete.")))
        }
        return recs
    }
}

enum ReferencePrivacyScore {
    static let adOrgs = [
        "google", "doubleclick", "facebook", "meta", "amazon ads", "amazon advertising",
        "twitter", "tiktok", "snap", "pinterest", "taboola", "outbrain", "criteo",
        "appnexus", "pubmatic", "openx", "rubicon", "sharethrough", "index exchange",
    ]
    static let trackingTokens = [
        "doubleclick", "googlesyndication", "googleadservices", "google-analytics",
        "googletagmanager", "adservice.google", "criteo", "taboola", "outbrain",
        "appnexus", "pubmatic", "openx", "rubicon", "sharethrough", "indexexchange",
        "scorecardresearch", "quantserve", "mixpanel", "segment.", "amplitude",
        "hotjar", "branch.io", "appsflyer", "adjust.", "facebook.net", "analytics",
    ]

    private static let adWords = WordList(adOrgs), trackingWords = WordList(trackingTokens)

    static func isAdHost(_ host: String) -> Bool {
        adWords.isIn(host)
    }

    static func isTrackingHost(_ host: String) -> Bool {
        trackingWords.isIn(host)
    }

    static func evaluate(connections: [Connection], alerts: [SecurityAlert],
                                resolvedHosts: [String: String] = [:]) -> PrivacyScore {
        func isLocal(_ c: Connection) -> Bool {
            c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true
        }
        func name(of c: Connection) -> String? {
            c.endpoint.host ?? resolvedHosts[c.endpoint.ip].flatMap { $0.isEmpty ? nil : $0 }
        }
        let ext = connections.filter { $0.direction == .outgoing && !isLocal($0) }
        let totalBytes = ext.reduce(UInt64(0)) { $0 + $1.bytesSent + $1.bytesReceived }

        var trackerHosts: Set<String> = [], adHosts: Set<String> = [], trackerBytes: UInt64 = 0
        for c in ext {
            let host = c.endpoint.displayHost
            guard let n = name(of: c) else { continue }
            if isTrackingHost(n) {
                trackerHosts.insert(host)
                trackerBytes += c.bytesSent + c.bytesReceived
            }
            if isAdHost(n) { adHosts.insert(host) }
        }

        let beaconCount = alerts.filter { $0.kind == .beacon }.count
        let suspPortCount = alerts.filter { $0.kind == .suspiciousPort }.count
        let criticalCount = alerts.filter { $0.severity == .critical }.count
        let warningCount = alerts.filter { $0.severity == .warning }.count

        var score = 100
        var factors: [PrivacyScore.Factor] = []

        if !trackerHosts.isEmpty {
            let p = min(trackerHosts.count * 4, 28)
            score -= p
            factors.append(.init(text: tr("\(trackerHosts.count) ad/tracking networks contacted"), penalty: p, bad: true,
                                 source: .trackers, rule: tr("4 points per tracking host, at most 28."), examples: Array(trackerHosts.sorted().prefix(8))))
        }
        if totalBytes > 0 && trackerBytes > 0 {
            let pct = Double(trackerBytes) / Double(totalBytes) * 100
            if pct > 3 {
                let p = min(Int(pct) / 3, 15)
                score -= p
                factors.append(.init(text: tr("\(Int(pct))% of traffic went to ad/tracking hosts"), penalty: p, bad: true,
                                     source: .trackers, rule: tr("1 point per 3% of outgoing traffic to tracking hosts above 3%, at most 15."), examples: Array(trackerHosts.sorted().prefix(8))))
            }
        }
        if adHosts.count > trackerHosts.count {
            let extra = adHosts.count - trackerHosts.count
            let p = min(extra * 3, 12)
            score -= p
            factors.append(.init(text: tr("\(adHosts.count) ad-network hosts"), penalty: p, bad: true,
                                 source: .trackers, rule: tr("3 points per ad-network host beyond the tracking hosts, at most 12."), examples: Array(adHosts.sorted().prefix(8))))
        }
        if beaconCount > 0 {
            let p = min(beaconCount * 12, 24)
            score -= p
            factors.append(.init(text: tr("\(beaconCount) beaconing destinations"), penalty: p, bad: true,
                                 source: .beaconing, rule: tr("12 points per beaconing destination, at most 24."), examples: Array(alerts.filter { $0.kind == .beacon }.map(\.entity).prefix(8))))
        }
        if suspPortCount > 0 {
            let p = min(suspPortCount * 7, 18)
            score -= p
            factors.append(.init(text: tr("\(suspPortCount) suspicious-port contacts"), penalty: p, bad: true,
                                 source: .suspiciousPorts, rule: tr("7 points per suspicious-port contact, at most 18."), examples: Array(alerts.filter { $0.kind == .suspiciousPort }.map(\.entity).prefix(8))))
        }
        if criticalCount > 0 {
            let p = min(criticalCount * 10, 20)
            score -= p
            factors.append(.init(text: tr("\(criticalCount) critical alerts"), penalty: p, bad: true,
                                 source: .criticalAlerts, rule: tr("10 points per critical alert, at most 20."), examples: Array(alerts.filter { $0.severity == .critical }.map(\.message).prefix(8))))
        }
        if warningCount > 5 {
            let p = min((warningCount - 5) * 2, 10)
            score -= p
            factors.append(.init(text: tr("\(warningCount) warnings"), penalty: p, bad: true,
                                 source: .warnings, rule: tr("2 points per warning beyond the first 5, at most 10."), examples: Array(alerts.filter { $0.severity == .warning }.map(\.message).prefix(8))))
        }

        let secureBytes = ext.filter { [443, 8443].contains(Int($0.endpoint.port)) }
            .reduce(UInt64(0)) { $0 + $1.bytesSent + $1.bytesReceived }
        if totalBytes > 0 && Double(secureBytes) / Double(totalBytes) > 0.7 {
            factors.append(.init(text: tr("\(Int(Double(secureBytes) / Double(totalBytes) * 100))% of traffic on HTTPS ports"), penalty: 0, bad: false,
                                 source: .encryptedTraffic, rule: tr("Shown when more than 70% of outgoing traffic uses ports 443 or 8443. It does not add points.")))
        }
        if !ext.isEmpty && trackerHosts.isEmpty {
            factors.append(.init(text: tr("No ad or tracking networks contacted"), penalty: 0, bad: false, source: .trackers,
                                 rule: tr("No outgoing connection went to a known ad or tracking host.")))
        }

        score = max(0, min(100, score))
        let grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F"
        let label = score >= 80 ? tr("Excellent") : score >= 60 ? tr("Good") : score >= 40 ? tr("Average##score") : score >= 20 ? tr("Weak") : tr("Critical##score")
        return PrivacyScore(score: score, grade: grade, label: label, factors: factors)
    }
}
