import Foundation

public struct ConfigurationUsage: Sendable, Hashable {
    public struct ListUse: Sendable, Hashable, Identifiable {
        public var list: Blocklist
        public var references: [Reference]
        public var id: UUID { list.id }
    }

    public struct ScheduleUse: Sendable, Hashable, Identifiable {
        public var schedule: Schedule
        public var references: [Reference]
        public var id: UUID { schedule.id }
    }

    public static let autoBlockNamePrefix = "Auto-block "
    public static let rateBlockNamePrefix = "Connection rate limit: "

    public var limitedApps: [AppLimit]
    public var routedRules: [Rule]
    public var inspectionRulesOn: Int
    public var inspectionDropRules: Int
    public var autoBlockRules: [Rule]
    public var rateBlockRules: [Rule]
    public var lists: [ListUse]
    public var schedules: [ScheduleUse]

    public static func gather(settings: AppSettings, rules: [Rule], profiles: [Profile], schedules: [Schedule],
                              blocklists: [Blocklist], appGroups: [AppGroup], now: Date) -> ConfigurationUsage {
        func references(_ target: ReferenceTarget) -> [Reference] {
            ReferenceFinder.references(to: target, rules: rules, appGroups: appGroups, profiles: profiles,
                                       blocklists: blocklists, settings: settings)
        }
        func inForce(_ rule: Rule, prefix: String) -> Bool {
            rule.isEnabled && rule.name.hasPrefix(prefix) && !rule.lifetime.isExpired(at: now)
        }
        let on = settings.inspectionCatalogRules.intersection(PacketRuleCatalog.all.map(\.sid))
        return ConfigurationUsage(
            limitedApps: settings.appLimits.filter { !$0.isEmpty }.sorted { $0.app.name.localizedCaseInsensitiveCompare($1.app.name) == .orderedAscending },
            routedRules: rules.filter { $0.routeVia != nil }.sorted { $0.displayName(appGroups: appGroups) < $1.displayName(appGroups: appGroups) },
            inspectionRulesOn: on.count,
            inspectionDropRules: settings.inspectionDropRules.intersection(on).count,
            autoBlockRules: rules.filter { inForce($0, prefix: autoBlockNamePrefix) },
            rateBlockRules: rules.filter { inForce($0, prefix: rateBlockNamePrefix) },
            lists: blocklists.map { ListUse(list: $0, references: references(.blocklist($0.id))) }
                .filter { $0.list.isEnabled || !$0.references.isEmpty },
            schedules: schedules.map { ScheduleUse(schedule: $0, references: references(.schedule($0.id))) }
                .filter { !$0.references.isEmpty })
    }

    public static func rateSummary(_ policy: ConnectionRatePolicy) -> String {
        var parts: [String] = []
        if policy.mode != .off {
            parts.append("Limit \(policy.maxConnections) per \(policy.windowSeconds) s, \(policy.mode.title)")
        }
        if policy.detectsScans { parts.append("Scans detected") }
        return parts.isEmpty ? "Off" : parts.joined(separator: ", ")
    }

    public static func limitSummary(_ limit: AppLimit) -> String {
        var parts: [String] = []
        if let bytes = limit.dailyBytes, bytes > 0 { parts.append(ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .decimal) + " a day") }
        if let down = limit.downBytesPerSecond { parts.append("down " + ByteCountFormatter.string(fromByteCount: Int64(down), countStyle: .decimal) + "/s") }
        if let up = limit.upBytesPerSecond { parts.append("up " + ByteCountFormatter.string(fromByteCount: Int64(up), countStyle: .decimal) + "/s") }
        if limit.limitsOtherUDP, limit.speed.isActive { parts.append("UDP too") }
        return parts.joined(separator: ", ")
    }
}
