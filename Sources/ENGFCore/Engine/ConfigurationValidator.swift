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

    public struct Problem: Sendable, Hashable {
        public let ruleID: UUID?
        public let text: String
        public var holdsBack = true
    }

    public static func problems(in configuration: FilterConfiguration) -> [String] { check(configuration).filter(\.holdsBack).map(\.text) }

    public static func check(_ configuration: FilterConfiguration) -> [Problem] {
        let found = overLimits(configuration)
        guard found.isEmpty else { return found.map { Problem(ruleID: nil, text: $0) } }
        return ruleProblems(configuration) + objectProblems(configuration).map { Problem(ruleID: nil, text: $0) }
    }

    private static func overLimits(_ configuration: FilterConfiguration) -> [String] {
        var found: [String] = []
        func tooMany(_ count: Int, _ limit: Int, _ problem: (_ count: String, _ limit: String) -> String) {
            if count > limit { found.append(problem(String(count), String(limit))) }
        }
        tooMany(configuration.rules.count, Limit.rules) { stored("\($0) rules (at most \($1))") }
        tooMany(configuration.groups.count, Limit.groups) { stored("\($0) rule groups (at most \($1))") }
        tooMany(configuration.appGroups.count, Limit.appGroups) { stored("\($0) application groups (at most \($1))") }
        tooMany(configuration.hostGroups.count, Limit.hostGroups) { stored("\($0) host groups (at most \($1))") }
        tooMany(configuration.portGroups.count, Limit.portGroups) { stored("\($0) port groups (at most \($1))") }
        tooMany(configuration.schedules.count, Limit.schedules) { stored("\($0) schedules (at most \($1))") }
        tooMany(configuration.blocklists.count, Limit.blocklists) { stored("\($0) blocklists (at most \($1))") }
        for g in configuration.hostGroups { tooMany(g.entries.count, Limit.entriesPerGroup) { stored("\($0) entries in host group \(g.name) (at most \($1))") } }
        for g in configuration.appGroups { tooMany(g.members.count, Limit.membersPerAppGroup) { stored("\($0) members in application group \(g.name) (at most \($1))") } }
        let patternTotal = configuration.hostGroups.reduce(0) { $0 + min($1.patterns.count, Limit.bytePatterns + 1) }
        tooMany(patternTotal, Limit.bytePatterns) { stored("\($0) byte patterns (at most \($1))") }
        for g in configuration.hostGroups { tooMany(g.patterns.count, BytePattern.maximumPerObject) { stored("\($0) byte patterns in \(g.name) (at most \($1))") } }
        return found
    }

    private static func ruleProblems(_ configuration: FilterConfiguration) -> [Problem] {
        let groupIDs = Set(configuration.groups.map(\.id))
        let appGroupIDs = Set(configuration.appGroups.map(\.id))
        let hostGroupIDs = Set(configuration.hostGroups.map(\.id))
        let portGroupIDs = Set(configuration.portGroups.map(\.id))
        let scheduleIDs = Set(configuration.schedules.map(\.id))
        return configuration.rules.filter(\.isEnabled).flatMap { rule in
            var found: [String] = []
            var name: String { rule.storedDisplayName(appGroups: configuration.appGroups) }
            if !groupIDs.contains(rule.groupID) { found.append(stored("rule \(name) is in a group that does not exist")) }
            if case .group(let id) = rule.condition.app, !appGroupIDs.contains(id) { found.append(stored("rule \(name) names an application group that does not exist")) }
            if case .group(let id) = rule.condition.server, !hostGroupIDs.contains(id) { found.append(stored("rule \(name) names a host group that does not exist")) }
            if case .regex(let pattern) = rule.condition.server, !HostRegex.isValid(pattern) { found.append(stored("rule \(name) has a regular expression that cannot be used")) }
            if case .group(let id) = rule.condition.port, !portGroupIDs.contains(id) { found.append(stored("rule \(name) names a port group that does not exist")) }
            func isMissing(_ schedule: UUID?) -> Bool { schedule.map { !scheduleIDs.contains($0) } ?? false }
            if isMissing(rule.scheduleID) { found.append(stored("rule \(name) uses a schedule that does not exist")) }
            var problems = found.map { Problem(ruleID: rule.id, text: $0) }
            if configuration.routingEnabled, let route = rule.routeOutsideVPN(in: configuration) {
                problems.append(Problem(ruleID: rule.id, text: stored("rule \(name) cannot use its route via \(route): what it matches may only leave through a VPN"), holdsBack: false))
            }
            guard isMissing(rule.sectionScheduleID) else { return problems }
            let text = [rule.action, rule.scheduledAction].contains(.deny)
                ? stored("rule \(name) only blocks: its separator uses a schedule that does not exist")
                : stored("rule \(name) does nothing: its separator uses a schedule that does not exist")
            return problems + [Problem(ruleID: rule.id, text: text, holdsBack: false)]
        }
    }

    private static func objectProblems(_ configuration: FilterConfiguration) -> [String] {
        let scheduleIDs = Set(configuration.schedules.map(\.id))
        var found: [String] = []
        for g in configuration.hostGroups where g.kind == .application {
            if g.ports.count > PortGroup.maxEntries { found.append(stored("own application \(g.name) has more than \(String(PortGroup.maxEntries)) ports")) }
            else if !g.ports.allSatisfy(PortGroup.isValid) { found.append(stored("own application \(g.name) has a port that cannot be read")) }
        }
        for g in configuration.hostGroups where !g.patterns.isEmpty {
            if g.kind != .application { found.append(patternsMisplaced(in: g)) }
            else if let bad = g.patterns.compactMap(\.problem).first { found.append(stored("own application \(g.name) has a byte pattern that cannot be used: \(bad)")) }
        }
        for group in configuration.appGroups where group.tags.count > AppGroup.maxTags {
            found.append(stored("application group \(group.name) has more than \(String(AppGroup.maxTags)) tags"))
        }
        for group in configuration.appGroups {
            if let id = group.scheduleID, !scheduleIDs.contains(id) { found.append(stored("application group \(group.name) uses a schedule that does not exist")) }
        }
        let listIDs = Set(configuration.blocklists.map(\.id))
        for (list, schedule) in Array(configuration.listSchedules) + Array(configuration.listGroupSchedules ?? [:]) {
            if !listIDs.contains(list) || !scheduleIDs.contains(schedule) { found.append(stored("a list schedule refers to a list or schedule that does not exist")) }
        }
        return found
    }

    private static func patternsMisplaced(in object: HostGroup) -> String {
        switch object.kind {
        case .group: stored("host group \(object.name) carries byte patterns, only an own application may")
        case .host: stored("host \(object.name) carries byte patterns, only an own application may")
        case .network: stored("network \(object.name) carries byte patterns, only an own application may")
        case .range: stored("range \(object.name) carries byte patterns, only an own application may")
        case .application: stored("own application \(object.name) carries byte patterns, only an own application may")
        }
    }

    static func updateProblem(_ found: FilterReading.Problem) -> String? {
        let (count, limit) = (String(found.numbers.0), String(found.numbers.1))
        return switch found.kind {
        case 26: stored("the update carries a revert plan, which only the filter makes")
        case 27: stored("a blocklist arrived with \(count) entries, not the \(limit) it announced")
        case 28: stored("a blocklist of \(count) entries (at most \(limit))")
        case 29: stored("\(count) blocklist entries in one update (at most \(limit))")
        case 30: stored("\(count) networks in the ranges of host groups (at most \(limit))")
        default: nil
        }
    }
}

extension Rule {
    private static let tunnels = ["utun", "ipsec", "ppp", "tun", "tap"]

    func routeOutsideVPN(in configuration: FilterConfiguration) -> String? {
        guard asksForRelay, case .interface(let name)? = routeVia, !Self.tunnels.contains(where: name.hasPrefix) else { return nil }
        switch condition.server {
        case .any, .domain, .regex: break
        case .host(let host) where IPAddress(host) == nil: break
        default: return nil
        }
        if vpn == .required { return name }
        guard configuration.vpnKillSwitch, vpn != .exempt else { return nil }
        let isLetOut = configuration.rules.contains { $0.isEnabled && $0.vpn == .exempt && ($0.condition.app == condition.app || $0.condition.app == .any || condition.app == .any) }
        return isLetOut ? nil : name
    }
}
