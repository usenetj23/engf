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
        case .off: tr("Not running")
        case .on: tr("On, no bypass seen")
        case .bypassed(let system, let programs, let browsers):
            tr("Bypassed by \(Self.list(system: system, programs: programs.count, browsers: browsers.count))")
        }
    }

    private static func list(system: Bool, programs: Int, browsers: Int) -> String {
        [system ? tr("system lookups") : nil, programs == 0 ? nil : tr("\(programs) programs"), browsers == 0 ? nil : tr("\(browsers) browsers")]
            .compactMap { $0 }.joined(separator: ", ")
    }

    var names: [String] {
        if case .bypassed(_, let programs, let browsers) = self { return programs + browsers }
        return []
    }

}

public enum AuditPostureEngine {
    static let sharedSystemHelpers: Set<String> = [
        "com.apple.WebKit.Networking", "com.apple.WebKit.WebContent", "com.apple.WebKit.GPU",
        "com.apple.nsurlsessiond", "com.apple.cloudd", "com.apple.CFNetwork.AuthBrokerAgent",
    ]
    static let sharedSystemHelperPaths: Set<String> = ["/usr/libexec/nsurlsessiond"]

    static func isSharedSystemHelper(_ app: AppIdentity) -> Bool {
        guard app.signing.kind == .appleSystem else { return false }
        return app.bundleID.map(sharedSystemHelpers.contains) == true || sharedSystemHelperPaths.contains(app.path)
    }

    static func isShared(_ ref: AppRef) -> Bool {
        ref.bundleID.map(sharedSystemHelpers.contains) == true || ref.path.map(sharedSystemHelperPaths.contains) == true
    }

    public static let rulesToReviewID = "rulesToReview"

    static func lines(_ p: AuditPosture, _ answer: AuditAnswer) -> [AuditLine] {
        let off = " " + tr("Not in effect while the filter is not enforcing.")
        var lines: [AuditLine] = []
        func points(_ line: AuditAnswer.Line) -> (earned: Double, most: Double) { answer.points[line] ?? (0, 0) }

        lines.append(AuditLine(
            id: "filter", title: tr("Filter"),
            detail: p.paused ? tr("\(p.status.shortText), paused") : p.monitorOnly ? tr("\(p.status.shortText), monitoring only") : p.status.shortText,
            points: points(.filter).earned, maxPoints: points(.filter).most,
            rule: tr("30 points when the filter is active, not paused and not in monitoring mode. Without it nothing is blocked and no other line counts.")))

        lines.append(AuditLine(
            id: "mode", title: tr("Connections without a rule"), detail: p.lockdown ? tr("Lockdown") : p.mode.title,
            points: points(.mode).earned, maxPoints: points(.mode).most,
            rule: tr("15 points for Silent Deny or Lockdown, 12 for Alert (a program waits for your answer), 0 for Silent Allow.") + off))

        lines.append(AuditLine(
            id: "incoming", title: tr("Incoming connections"), detail: p.lockdown ? tr("Lockdown") : p.incomingDefault.title,
            points: points(.incoming).earned, maxPoints: points(.incoming).most,
            rule: tr("10 points when incoming connections no rule decides are denied (or Lockdown is on). The local network is handled by its own setting.") + off))

        let stale = p.staleBlocklists
        lines.append(AuditLine(
            id: "blocklists", title: tr("Blocklists"),
            detail: stale > 0 ? tr("\(p.enabledBlocklists) enabled, \(stale) outdated") : tr("\(p.enabledBlocklists) enabled"),
            points: points(.blocklists).earned, maxPoints: points(.blocklists).most,
            rule: tr("5 points for one or two enabled blocklists, 8 for three or more. An outdated subscription (its last download failed, or it was not checked for twice its interval and at least 14 days) counts half: the points are multiplied by the share of lists, an outdated one counting half, and rounded.") + off,
            examples: Array(p.staleBlocklistNames.prefix(8))))

        lines.append(AuditLine(
            id: "lock", title: tr("Settings lock"), detail: p.settingsLocked ? tr("On") : tr("Off"),
            points: points(.lock).earned, maxPoints: points(.lock).most,
            rule: tr("3 points when changing settings needs authentication.") + off))

        let exposure = answer.openRules
        lines.append(AuditLine(
            id: "anyServer", title: tr("Rules allowing any server"), detail: tr("\(exposure.count) rules"),
            points: points(.anyServer).earned, maxPoints: points(.anyServer).most,
            rule: tr("14 points times e to the power of minus the exposure divided by 20. Each enabled Allow rule for any server adds: 3 for any port, 1.5 for a port other than 80 and 443, 0.5 for 80 or 443, nothing for one app or macOS daemon on 80 or 443 (a command-line tool such as curl, or a shared system helper such as WebKit Networking, still counts); times 2 for a shared system helper on other ports or macOS background services, times 2 for a developer, a group or a tag of programs, times 3 for every program.") + off,
            examples: exposure.prefix(8).map(\.title)))

        lines.append(AuditLine(
            id: "unanswered", title: tr("Unanswered alerts"), detail: "\(p.unansweredAlerts)", points: points(.unanswered).earned, maxPoints: points(.unanswered).most,
            rule: tr("5 points with no alert waiting, 3 for one to three, 1 for four to nine, 0 for ten or more.") + off))

        return lines + infoLines(p, isSyslogOpen: answer.isSyslogOpen)
    }

    private static func infoLines(_ p: AuditPosture, isSyslogOpen: Bool) -> [AuditLine] {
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
        if isSyslogOpen, let host = p.syslogHost {
            lines.append(AuditLine(
                id: "syslogPlain", title: tr("Syslog without encryption"), detail: tr("\(p.syslogTransport.title) to \(host)"),
                points: 0, maxPoints: 0,
                rule: tr("Information, no points: findings and connections go to a syslog server outside the local network over UDP or TCP, so anyone on the way can read them. TLS encrypts them. Shared addresses (100.64.0.0/10, carrier NAT and tunnels such as Tailscale) count as local. A name counts as outside unless it has no dot or ends in .local, .lan, .home.arpa, .internal, .localhost, .localdomain, .corp, .home or .intranet.")))
        }
        return lines
    }
}
