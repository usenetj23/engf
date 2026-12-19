import Foundation

public struct ReportCount: Sendable, Hashable, Identifiable {
    public var label: String
    public var count: Int
    public var id: String { label }
    public init(label: String, count: Int) { self.label = label; self.count = count }
}

public struct ReportModel: Sendable, Hashable {
    public static let topLimit = 10

    public var period: ComparisonPeriod
    public var interval: DateInterval
    public var generatedAt: Date
    public var totals: TrafficTotals
    public var topApps: [PeriodEntry]
    public var topHosts: [PeriodEntry]
    public var topCountries: [PeriodEntry]
    public var blockedByRule: [ReportCount]
    public var findings: [ReportCount]
    public var comparison: PeriodComparison
    public var configurationChanges: [ConfigurationDayDigest] = []
    public var audit: ReportAudit?
    public var benchmark: ReportBenchmark?

    public var allowed: Int { max(totals.connections - totals.denied, 0) }
    public var blocked: Int { totals.denied }

    public static func build(period: ComparisonPeriod, now: Date, calendar: Calendar = .current, ledger: TrafficLedger,
                             connections: some Collection<Connection>, ruleNames: [UUID: String], alerts: [SecurityAlert],
                             showLocations: Bool, versions: [ConfigurationSnapshot.Header] = [],
                             audit: SecurityAudit? = nil, macCheck: MacCheck? = nil, benchmark: MacBenchmarkReport? = nil) -> ReportModel {
        let w = period.windows(now: now, calendar: calendar)
        let current = PeriodAggregate.make(interval: w.current, resolution: w.resolution, ledger: ledger, connections: connections, showLocations: showLocations)
        let previous = PeriodAggregate.make(interval: w.previous, resolution: w.resolution, ledger: ledger, connections: connections, showLocations: showLocations)
        func top(_ entries: [String: PeriodEntry]) -> [PeriodEntry] {
            entries.values.sorted { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : ($0.connections != $1.connections ? $0.connections > $1.connections : $0.name < $1.name) }
                .prefix(topLimit).map { $0 }
        }
        var blocked: [String: Int] = [:]
        for c in connections where c.isDenied && c.lastSeen >= w.current.start && c.lastSeen < w.current.end {
            blocked[blockLabel(c.verdict, ruleNames: ruleNames), default: 0] += max(c.connectionCount, 1)
        }
        var found: [SecurityAlertKind: Int] = [:]
        for a in alerts where a.occurredAt >= w.current.start && a.occurredAt < w.current.end { found[a.kind, default: 0] += 1 }
        return ReportModel(period: period, interval: w.current, generatedAt: now, totals: current.totals,
                           topApps: top(current.apps), topHosts: top(current.hosts), topCountries: top(current.countries),
                           blockedByRule: ranked(blocked), findings: ranked(Dictionary(uniqueKeysWithValues: found.map { ($0.key.title, $0.value) })),
                           comparison: PeriodComparison.compare(current: current, previous: previous),
                           configurationChanges: ConfigurationVersions.dailyDigest(versions, in: w.current, calendar: calendar),
                           audit: ReportAudit.build(audit: audit, macCheck: macCheck, alerts: alerts, interval: w.current),
                           benchmark: benchmark.map(ReportBenchmark.build))
    }

    private static func ranked(_ counts: [String: Int]) -> [ReportCount] {
        counts.map { ReportCount(label: $0.key, count: $0.value) }.sorted { $0.count != $1.count ? $0.count > $1.count : $0.label < $1.label }
    }

    static func blockLabel(_ verdict: Verdict, ruleNames: [UUID: String]) -> String {
        switch verdict.source {
        case .rule(let id): ruleNames[id].map { "Rule: \($0)" + failedCondition(verdict, ruleID: id) } ?? "A rule that was deleted"
        case .blocklist: "Blocklist"
        case .modeDefault: "Default of the filter mode"
        case .oneTimeDecision: "Your answer to an alert"
        case .lockdown: "Lockdown"
        case .vpnKillSwitch: "VPN kill switch"
        case .callMode: "Call mode"
        case .dataLimit: "Data limit"
        case .intrusionPrevention: "Intrusion prevention"
        case .protocolMismatch: "Protocol does not match the port"
        case .bytePattern: "Byte pattern"
        case .weakTls: "Weak TLS negotiated"
        case .incomingDefault, .localNetworkIncoming: "Incoming connections default"
        case .filterDisabled, .systemEssential, .paused: "Other"
        }
    }

    private static func failedCondition(_ verdict: Verdict, ruleID: UUID) -> String {
        switch ExplanationSource(reason: verdict.reason, ruleID: ruleID, action: verdict.action) {
        case .vpnRequired: ", only through a VPN"
        case .exitCountry: ", exit country not allowed"
        default: ""
        }
    }
}
