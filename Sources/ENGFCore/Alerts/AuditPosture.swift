import Foundation

public struct AuditPosture: Sendable, Hashable {
    public var status: FilterStatus
    public var monitorOnly: Bool
    public var paused: Bool
    public var lockdown: Bool
    public var mode: OperatingMode
    public var incomingDefault: IncomingDefault
    public var enabledBlocklists: Int
    public var settingsLocked: Bool
    public var rules: [Rule]
    public var unansweredAlerts: Int

    public init(status: FilterStatus, monitorOnly: Bool = false, paused: Bool = false, lockdown: Bool = false,
                mode: OperatingMode = .alert, incomingDefault: IncomingDefault = .allow, enabledBlocklists: Int = 0,
                settingsLocked: Bool = false, rules: [Rule] = [], unansweredAlerts: Int = 0) {
        self.status = status; self.monitorOnly = monitorOnly; self.paused = paused; self.lockdown = lockdown
        self.mode = mode; self.incomingDefault = incomingDefault; self.enabledBlocklists = enabledBlocklists
        self.settingsLocked = settingsLocked; self.rules = rules; self.unansweredAlerts = unansweredAlerts
    }

    public var isEnforcing: Bool { status == .active && !monitorOnly && !paused }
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

        let listPoints = !on ? 0.0 : p.enabledBlocklists >= 3 ? blocklistPoints : p.enabledBlocklists >= 1 ? 5 : 0
        lines.append(AuditLine(
            id: "blocklists", title: "Blocklists", detail: "\(p.enabledBlocklists) enabled", points: listPoints, maxPoints: blocklistPoints,
            rule: "5 points for one or two enabled blocklists, 8 for three or more. " + off))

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

        let score = Int(lines.reduce(0) { $0 + $1.points })
        return (lines, score, exposure)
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
