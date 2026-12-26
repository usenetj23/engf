import Foundation

public struct RulesArchive: Codable, Sendable, Equatable {
    public static let currentVersion = 3
    public static let maxSchedules = 200
    public static let maxBytes = 20 * 1024 * 1024

    public var version: Int
    public var exportedAt: Date
    public var groups: [RuleGroup]
    public var rules: [Rule]
    public var appGroups: [AppGroup]
    public var hostGroups: [HostGroup]?
    public var portGroups: [PortGroup]?
    public var separators: [Separator]?
    public var order: [UUID]?
    public var listNames: [String: String]?
    public var schedules: [Schedule]?
    public var appVersion: String?
    public var deletedRules: [Tombstone]?
    public var profiles: [Profile]?
    public var settings: AppSettings?

    public struct Tombstone: Codable, Sendable, Equatable, Hashable {
        public static let maximum = 5_000
        public static let keptFor: TimeInterval = 180 * 86_400
        public var id: UUID
        public var at: Date
        public var isMerged: Bool?
        public init(id: UUID, at: Date, isMerged: Bool? = nil) { self.id = id; self.at = at; self.isMerged = isMerged }

        public static func pruned(_ stones: [Tombstone], now: Date = Date()) -> [Tombstone] {
            Array(stones.filter { now.timeIntervalSince($0.at) <= keptFor }.sorted { $0.at > $1.at }.prefix(maximum))
        }
    }

    public struct Separator: Codable, Sendable, Equatable {
        public var id: UUID
        public var name: String
        public var color: GroupColor
        public var members: [UUID]
        public var groups: [UUID]
        public var excluded: [UUID]
        public var isBelow: Bool
        public var isOff: Bool
        public var automatic: String?
        public var scheduleID: UUID?
        public var keepsAtBottom: Bool?

        public init(id: UUID, name: String, color: GroupColor, members: [UUID], groups: [UUID], excluded: [UUID],
                    isBelow: Bool, isOff: Bool, automatic: String?, scheduleID: UUID? = nil,
                    keepsAtBottom: Bool? = nil) {
            self.id = id; self.name = name; self.color = color; self.members = members; self.groups = groups
            self.excluded = excluded; self.isBelow = isBelow; self.isOff = isOff; self.automatic = automatic
            self.scheduleID = scheduleID; self.keepsAtBottom = keepsAtBottom
        }
    }

    public init(exportedAt: Date = Date(), groups: [RuleGroup], rules: [Rule], appGroups: [AppGroup] = [], hostGroups: [HostGroup]? = nil, portGroups: [PortGroup]? = nil,
                separators: [Separator]? = nil, order: [UUID]? = nil, listNames: [String: String]? = nil, schedules: [Schedule]? = nil) {
        version = Self.formatVersion(rules: rules, appGroups: appGroups, separators: separators ?? [], isOrdered: order != nil)
        self.exportedAt = exportedAt
        self.groups = groups
        self.rules = rules
        self.appGroups = appGroups
        self.hostGroups = hostGroups
        self.portGroups = portGroups
        self.separators = separators
        self.order = order
        self.listNames = listNames
        self.schedules = schedules.flatMap { $0.isEmpty ? nil : $0 }
    }

    private static func formatVersion(rules: [Rule], appGroups: [AppGroup], separators: [Separator], isOrdered: Bool) -> Int {
        let usesSchedules = rules.contains { $0.scheduleID != nil } || appGroups.contains { $0.scheduleID != nil }
            || separators.contains { $0.scheduleID != nil }
        if usesSchedules { return 3 }
        return isOrdered || separators.contains(where: \.isOff) ? 2 : 1
    }

    public enum ImportError: Error, Equatable, LocalizedError {
        case tooLarge, unsupportedVersion(Int), invalid(String)
        public var errorDescription: String? {
            switch self {
            case .tooLarge: "The file is too large to be a rules export."
            case .unsupportedVersion(let v): "This rules file uses format version \(v), which this version of eNGF does not understand."
            case .invalid(let m): "The rules file is not valid: \(m)"
            }
        }
    }

    public func encoded() throws -> Data {
        let writer = JSONEncoder()
        writer.outputFormatting = [.prettyPrinted, .sortedKeys]
        writer.dateEncodingStrategy = .iso8601
        return try writer.encode(self)
    }

    public static func decode(_ data: Data) throws -> RulesArchive {
        if data.count > maxBytes { throw ImportError.tooLarge }
        let reader = JSONDecoder()
        reader.dateDecodingStrategy = .iso8601
        var archive: RulesArchive
        do {
            archive = try reader.decode(RulesArchive.self, from: data)
        } catch {
            throw ImportError.invalid(String(describing: error))
        }
        if archive.version > currentVersion { throw ImportError.unsupportedVersion(archive.version) }
        if let problem = archive.firstProblem { throw ImportError.invalid(problem) }
        for index in archive.rules.indices { archive.rules[index].sectionScheduleID = nil }
        return archive
    }

    private var firstProblem: String? {
        if let group = hostGroups?.first(where: { !$0.isWellFormed }) {
            return "host group “\(group.name)” has too many or unreadable entries"
        }
        let unreadablePorts = { (group: PortGroup) in
            group.entries.count > PortGroup.maxEntries || !group.entries.allSatisfy(PortGroup.isValid)
        }
        if let group = portGroups?.first(where: unreadablePorts) {
            return "port group “\(group.name)” has too many or unreadable entries"
        }
        let timetables = schedules ?? []
        if timetables.count > Self.maxSchedules || !timetables.allSatisfy(\.isWellFormed) {
            return "too many or unreadable schedules"
        }
        let known = Set(groups.map(\.id))
        for rule in rules {
            if let issue = RuleValidator.validate(rule).first { return "rule “\(rule.displayName())”: \(issue)" }
            if !known.contains(rule.groupID) { return "rule “\(rule.displayName())” refers to a missing group" }
        }
        return nil
    }
}

public enum RuleValidator {
    public static func validate(_ rule: Rule) -> [String] {
        [serverProblem(rule.condition.server), actionProblem(rule), scheduleProblem(rule), portProblem(rule.condition.port),
         rule.routeVia?.problem].compactMap { $0 }
    }

    private static func serverProblem(_ server: ServerMatcher) -> String? {
        switch server {
        case .host(let name) where !DomainName.isValid(name):
            "“\(name)” is not a valid host name"
        case .domain(let name) where !DomainName.isValid(name):
            "“\(name)” is not a valid domain"
        case .regex(let pattern) where !HostRegex.isValid(pattern):
            "“\(pattern)” is not a valid regular expression (at most \(HostRegex.maxPatternLength) characters)"
        case .unsupported(let kind, _):
            "this version of eNGF does not know the server kind “\(kind)”"
        default:
            nil
        }
    }

    private static func actionProblem(_ rule: Rule) -> String? {
        guard rule.action == .pass, rule.extras?.isEmpty ?? true else { return nil }
        return "a rule that only continues needs something to do"
    }

    private static func scheduleProblem(_ rule: Rule) -> String? {
        guard let scheduled = rule.scheduledAction, scheduled == .pass || rule.action == .pass else { return nil }
        return "a rule cannot switch to or from only continuing on a schedule"
    }

    private static func portProblem(_ port: PortMatcher) -> String? {
        switch port {
        case .range(let low, let high) where low > high: "port range \(low) to \(high) is reversed"
        case .single(0): "port 0 is not valid"
        default: nil
        }
    }
}
