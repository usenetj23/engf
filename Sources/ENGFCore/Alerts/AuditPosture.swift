import Foundation

public struct RuleReview: Sendable, Hashable {
    public var rules: Int
    public var findings: [String]

    public init(rules: Int = 0, findings: [String] = []) { self.rules = rules; self.findings = findings }
}

public struct AuditPosture: Sendable, Hashable {
    public var status: FilterStatus
    public var monitorOnly: Bool
    public var paused: Bool
    public var lockdown: Bool
    public var mode: OperatingMode
    public var incomingDefault: IncomingDefault
    public var enabledBlocklists: Int
    public var staleBlocklistNames: [String]
    public var settingsLocked: Bool
    public var rules: [Rule]
    public var unansweredAlerts: Int
    public var ruleReview: RuleReview
    public var syslogHost: String?
    public var syslogTransport: SyslogTransport
    public var dnsProtection: DNSProtectionAudit?

    public init(status: FilterStatus, monitorOnly: Bool = false, paused: Bool = false, lockdown: Bool = false,
                mode: OperatingMode = .alert, incomingDefault: IncomingDefault = .allow, enabledBlocklists: Int = 0,
                staleBlocklistNames: [String] = [], settingsLocked: Bool = false, rules: [Rule] = [], unansweredAlerts: Int = 0,
                ruleReview: RuleReview = RuleReview(), syslogHost: String? = nil, syslogTransport: SyslogTransport = .udp,
                dnsProtection: DNSProtectionAudit? = nil) {
        self.status = status; self.monitorOnly = monitorOnly; self.paused = paused; self.lockdown = lockdown
        self.mode = mode; self.incomingDefault = incomingDefault; self.enabledBlocklists = enabledBlocklists
        self.staleBlocklistNames = staleBlocklistNames
        self.settingsLocked = settingsLocked; self.rules = rules; self.unansweredAlerts = unansweredAlerts
        self.ruleReview = ruleReview
        self.syslogHost = syslogHost; self.syslogTransport = syslogTransport
        self.dnsProtection = dnsProtection
    }

    public var staleBlocklists: Int { min(staleBlocklistNames.count, enabledBlocklists) }
    public var freshBlocklists: Int { enabledBlocklists - staleBlocklists }

    public var isEnforcing: Bool { status == .active && !monitorOnly && !paused }
}

public enum DNSProtectionAudit: Sendable, Hashable {
    case off
    case on
    case bypassed(systemLookups: Bool, programs: [String], browsers: [String])

    public init(proxyActive: Bool, systemBypassed: Bool, dohFindings: [SecurityAlert]) {
        let doh = dohFindings.filter { $0.kind == .appDoH }
        let programs = Set(doh.filter { $0.severity != .info }.flatMap(\.appNames)).sorted()
        let browsers = Set(doh.filter { $0.severity == .info }.flatMap(\.appNames)).sorted()
        if !proxyActive { self = .off
        } else if systemBypassed || !programs.isEmpty || !browsers.isEmpty {
            self = .bypassed(systemLookups: systemBypassed, programs: programs, browsers: browsers)
        } else { self = .on }
    }

    var detail: String {
        switch self {
        case .off: "Not running"
        case .on: "On, no bypass seen"
        case .bypassed(let system, let programs, let browsers):
            "Bypassed by " + [system ? "system lookups" : nil, Self.count(programs.count, "program"), Self.count(browsers.count, "browser")]
                .compactMap { $0 }.joined(separator: ", ")
        }
    }

    var names: [String] {
        if case .bypassed(_, let programs, let browsers) = self { return programs + browsers }
        return []
    }

    private static func count(_ n: Int, _ noun: String) -> String? { n == 0 ? nil : "\(n) \(noun)\(n == 1 ? "" : "s")" }
}

public enum AuditPostureEngine {
    public static let maxPoints = 85.0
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

    public static func evaluate(_ p: AuditPosture) -> (lines: [AuditLine], score: Int, anyServerRules: [AnyServerRule]) {
        let on = p.isEnforcing
        let off = "Not in effect while the filter is not enforcing."
        var lines: [AuditLine] = []

        lines.append(AuditLine(
            id: "filter", title: "Filter", detail: p.status.shortText + (p.paused ? ", paused" : p.monitorOnly ? ", monitoring only" : ""),
            points: on ? filterPoints : 0, maxPoints: filterPoints,
            rule: "30 points when the filter is active, not paused and not in monitoring mode. Without it nothing is blocked and no other line counts."))

        let modeEarned = !on ? 0 : (p.lockdown || p.mode == .silentDeny) ? modePoints : p.mode == .alert ? 12 : 0
        lines.append(AuditLine(
            id: "mode", title: "Connections without a rule", detail: p.lockdown ? "Lockdown" : p.mode.title,
            points: modeEarned, maxPoints: modePoints,
            rule: "15 points for Silent Deny or Lockdown, 12 for Alert (a program waits for your answer), 0 for Silent Allow. " + off))

        lines.append(AuditLine(
            id: "incoming", title: "Incoming connections", detail: p.lockdown ? "Lockdown" : p.incomingDefault.title,
            points: on && (p.lockdown || p.incomingDefault == .deny) ? incomingPoints : 0, maxPoints: incomingPoints,
            rule: "10 points when incoming connections no rule decides are denied (or Lockdown is on). The local network is handled by its own setting. " + off))

        let stale = p.staleBlocklists
        lines.append(AuditLine(
            id: "blocklists", title: "Blocklists",
            detail: "\(p.enabledBlocklists) enabled" + (stale > 0 ? ", \(stale) outdated" : ""),
            points: on ? blocklistPoints(p) : 0, maxPoints: blocklistPoints,
            rule: "5 points for one or two enabled blocklists, 8 for three or more. An outdated subscription (its last download failed, or it was not checked for twice its interval and at least 14 days) counts half: the points are multiplied by the share of lists, an outdated one counting half, and rounded. " + off,
            examples: Array(p.staleBlocklistNames.prefix(8))))

        lines.append(AuditLine(
            id: "lock", title: "Settings lock", detail: p.settingsLocked ? "On" : "Off",
            points: on && p.settingsLocked ? lockPoints : 0, maxPoints: lockPoints,
            rule: "3 points when changing settings needs authentication. " + off))

        let exposure = anyServerExposure(p.rules)
        let exposureTotal = exposure.reduce(0) { $0 + $1.weight }
        let anyEarned = on ? (anyServerPoints * exp(-exposureTotal / exposureScale)).rounded() : 0
        lines.append(AuditLine(
            id: "anyServer", title: "Rules allowing any server", detail: "\(exposure.count) rule\(exposure.count == 1 ? "" : "s")",
            points: anyEarned, maxPoints: anyServerPoints,
            rule: "14 points times e to the power of minus the exposure divided by 20. Each enabled Allow rule for any server adds: 3 for any port, 1.5 for a port other than 80 and 443, 0.5 for 80 or 443, nothing for one app or macOS daemon on 80 or 443 (a command-line tool such as curl, or a shared system helper such as WebKit Networking, still counts); times 2 for a shared system helper on other ports or macOS background services, times 2 for a developer, a group or a tag of programs, times 3 for every program. " + off,
            examples: exposure.prefix(8).map(\.title)))

        let waiting = p.unansweredAlerts
        let waitingPoints = !on ? 0.0 : waiting == 0 ? unansweredPoints : waiting <= 3 ? 3 : waiting <= 9 ? 1 : 0
        lines.append(AuditLine(
            id: "unanswered", title: "Unanswered alerts", detail: "\(waiting)", points: waitingPoints, maxPoints: unansweredPoints,
            rule: "5 points with no alert waiting, 3 for one to three, 1 for four to nine, 0 for ten or more. " + off))

        lines += infoLines(p)

        let score = Int(lines.reduce(0) { $0 + $1.points })
        return (lines, score, exposure)
    }

    public static let rulesToReviewID = "rulesToReview"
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
                id: "dnsProtection", title: "DNS Protection", detail: dns.detail, points: 0, maxPoints: 0,
                rule: "Information, no points, shown while DNS Protection is turned on. Bypassed when the system's lookups do not reach it (iCloud Private Relay, a DNS profile or a VPN with its own DNS), or when a program or a browser looked names up over its own DNS over HTTPS in the last 24 hours, even one whose finding is ignored. On when none of that was seen; lookups that left no traffic cannot be seen. Not running when eNGF does not answer the system's lookups.",
                examples: dns.names))
        }
        let review = p.ruleReview
        if review.rules > 0 {
            lines.append(AuditLine(
                id: rulesToReviewID, title: "Rules to review", detail: "\(review.rules) rule\(review.rules == 1 ? "" : "s")",
                points: 0, maxPoints: 0,
                rule: "Information, no points: rules the last Tidy Up analysis suggests to delete, turn off or check (redundant, never reached, unused, the app is missing or changed, no identity check, a needless priority).",
                examples: review.findings))
        }
        if let host = p.syslogHost, p.syslogTransport != .tls, isPublicSyslogHost(host) {
            lines.append(AuditLine(
                id: "syslogPlain", title: "Syslog without encryption", detail: "\(p.syslogTransport.title) to \(host)",
                points: 0, maxPoints: 0,
                rule: "Information, no points: findings and connections go to a syslog server outside the local network over UDP or TCP, so anyone on the way can read them. TLS encrypts them. Shared addresses (100.64.0.0/10, carrier NAT and tunnels such as Tailscale) count as local. A name counts as outside unless it has no dot or ends in .local, .lan, .home.arpa, .internal, .localhost, .localdomain, .corp, .home or .intranet."))
        }
        return lines
    }

    static func blocklistPoints(_ p: AuditPosture) -> Double {
        let enabled = p.enabledBlocklists
        guard enabled > 0 else { return 0 }
        let full = enabled >= 3 ? blocklistPoints : 5
        let share = (Double(p.freshBlocklists) + Double(p.staleBlocklists) / 2) / Double(enabled)
        return (full * share).rounded()
    }

    static func anyServerExposure(_ rules: [Rule]) -> [AnyServerRule] {
        rules.compactMap { rule -> AnyServerRule? in
            guard rule.isEnabled, rule.action == .allow, rule.exceptionForBlocklistID == nil, rule.condition.server == .any else { return nil }
            var weight: Double
            var reasons: [String] = []
            switch rule.condition.port {
            case .any: weight = 3; reasons.append("any port")
            case .single(let port) where port == 80 || port == 443: weight = 0.5; reasons.append("web port")
            default: weight = 1.5; reasons.append("a port other than 80 and 443")
            }
            switch rule.condition.app {
            case .any: weight *= 3; reasons.append("every program")
            case .appleServices: weight *= 2; reasons.append("macOS background services")
            case .group, .tag, .developer: weight *= 2; reasons.append("several programs")
            case .app(let ref):
                let webPort = weight == 0.5
                if webPort, isOrdinaryWebClient(ref) { return nil }
                let shared = ref.bundleID.map(sharedSystemHelpers.contains) == true || ref.path.map(sharedSystemHelperPaths.contains) == true
                if shared {
                    if !webPort { weight *= 2 }
                    reasons.append("shared system helper")
                } else if webPort {
                    reasons.append("command-line tool any script can use")
                }
            }
            return AnyServerRule(id: rule.id, title: rule.title(), weight: weight, reason: reasons.joined(separator: ", "))
        }.sorted { ($0.weight, $1.title) > ($1.weight, $0.title) }
    }
}
