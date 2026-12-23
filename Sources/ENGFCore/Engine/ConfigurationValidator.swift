import Foundation

public enum ConfigurationValidator {
    public enum Limit {
        public static let rules = FilterLimits.rules
        public static let groups = FilterLimits.groups
        public static let appGroups = FilterLimits.appGroups
        public static let hostGroups = FilterLimits.hostGroups
        public static let portGroups = FilterLimits.portGroups
        public static let schedules = FilterLimits.schedules
        public static let blocklists = FilterLimits.blocklists
        public static let entriesPerGroup = FilterLimits.entriesPerGroup
        public static let membersPerAppGroup = FilterLimits.membersPerAppGroup
        public static let entriesPerList = FilterLimits.entriesPerList
        public static let entriesInAllLists = FilterLimits.entriesInAllLists
        public static let reported = 5
        public static let bytePatterns = FilterLimits.bytePatterns
    }

    public static func problems(in configuration: FilterConfiguration) -> [String] {
        var found: [String] = []
        func tooMany(_ count: Int, _ limit: Int, _ what: String) {
            if count > limit { found.append("\(count) \(what) (at most \(limit))") }
        }
        tooMany(configuration.rules.count, Limit.rules, "rules")
        tooMany(configuration.groups.count, Limit.groups, "rule groups")
        tooMany(configuration.appGroups.count, Limit.appGroups, "application groups")
        tooMany(configuration.hostGroups.count, Limit.hostGroups, "host groups")
        tooMany(configuration.portGroups.count, Limit.portGroups, "port groups")
        tooMany(configuration.schedules.count, Limit.schedules, "schedules")
        tooMany(configuration.blocklists.count, Limit.blocklists, "blocklists")
        for g in configuration.hostGroups { tooMany(g.entries.count, Limit.entriesPerGroup, "entries in host group \(g.name)") }
        for g in configuration.appGroups { tooMany(g.members.count, Limit.membersPerAppGroup, "members in application group \(g.name)") }
        let patternTotal = configuration.hostGroups.reduce(0) { $0 + min($1.patterns.count, Limit.bytePatterns + 1) }
        tooMany(patternTotal, Limit.bytePatterns, "byte patterns")
        for g in configuration.hostGroups { tooMany(g.patterns.count, BytePattern.maximumPerObject, "byte patterns in \(g.name)") }
        guard found.isEmpty else { return found }

        let groupIDs = Set(configuration.groups.map(\.id))
        let appGroupIDs = Set(configuration.appGroups.map(\.id))
        let hostGroupIDs = Set(configuration.hostGroups.map(\.id))
        let portGroupIDs = Set(configuration.portGroups.map(\.id))
        let scheduleIDs = Set(configuration.schedules.map(\.id))
        for rule in configuration.rules where rule.isEnabled {
            let name = rule.displayName(appGroups: configuration.appGroups)
            if !groupIDs.contains(rule.groupID) { found.append("rule \(name) is in a group that does not exist") }
            if case .group(let id) = rule.condition.app, !appGroupIDs.contains(id) { found.append("rule \(name) names an application group that does not exist") }
            if case .group(let id) = rule.condition.server, !hostGroupIDs.contains(id) { found.append("rule \(name) names a host group that does not exist") }
            if case .regex(let pattern) = rule.condition.server, !HostRegex.isValid(pattern) { found.append("rule \(name) has a regular expression that cannot be used") }
            if case .group(let id) = rule.condition.port, !portGroupIDs.contains(id) { found.append("rule \(name) names a port group that does not exist") }
            if let id = rule.scheduleID, !scheduleIDs.contains(id) { found.append("rule \(name) uses a schedule that does not exist") }
        }
        for g in configuration.hostGroups where g.kind == .application {
            if g.ports.count > PortGroup.maxEntries { found.append("own application \(g.name) has more than \(PortGroup.maxEntries) ports") }
            else if !g.ports.allSatisfy(PortGroup.isValid) { found.append("own application \(g.name) has a port that cannot be read") }
        }
        for g in configuration.hostGroups where !g.patterns.isEmpty {
            if g.kind != .application { found.append("\(g.kind.title.lowercased()) \(g.name) carries byte patterns, only an own application may") }
            else if let bad = g.patterns.compactMap(\.problem).first { found.append("own application \(g.name) has a byte pattern that cannot be used: \(bad)") }
        }
        for group in configuration.appGroups where group.tags.count > AppGroup.maxTags {
            found.append("application group \(group.name) has more than \(AppGroup.maxTags) tags")
        }
        for group in configuration.appGroups {
            if let id = group.scheduleID, !scheduleIDs.contains(id) { found.append("application group \(group.name) uses a schedule that does not exist") }
        }
        let listIDs = Set(configuration.blocklists.map(\.id))
        for (list, schedule) in Array(configuration.listSchedules) + Array(configuration.listGroupSchedules ?? [:]) {
            if !listIDs.contains(list) || !scheduleIDs.contains(schedule) { found.append("a list schedule refers to a list or schedule that does not exist") }
        }
        return found
    }

    public static func problems(in update: ConfigurationUpdate) -> [String] {
        var found = problems(in: update.configuration)
        if update.configuration.revertWindow?.plan != nil { found.append("the update carries a revert plan, which only the filter makes") }
        var total = 0
        for content in update.contents {
            let count = content.entries.count
            total += count
            if count != content.version.count { found.append("a blocklist arrived with \(count) entries, not the \(content.version.count) it announced") }
            if count > Limit.entriesPerList { found.append("a blocklist of \(count) entries (at most \(Limit.entriesPerList))") }
        }
        if total > Limit.entriesInAllLists { found.append("\(total) blocklist entries in one update (at most \(Limit.entriesInAllLists))") }
        return found
    }
}
