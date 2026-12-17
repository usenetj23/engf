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
        public init(id: UUID, at: Date) { self.id = id; self.at = at }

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
        let isScheduled = rules.contains { $0.scheduleID != nil } || appGroups.contains { $0.scheduleID != nil }
            || separators?.contains { $0.scheduleID != nil } == true
        self.version = isScheduled ? 3 : order != nil || separators?.contains(where: \.isOff) == true ? 2 : 1
        self.schedules = schedules?.isEmpty == true ? nil : schedules
        self.exportedAt = exportedAt; self.groups = groups; self.rules = rules; self.appGroups = appGroups; self.hostGroups = hostGroups
        self.portGroups = portGroups
        self.separators = separators; self.order = order; self.listNames = listNames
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
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try e.encode(self)
    }

    public static func decode(_ data: Data) throws -> RulesArchive {
        guard data.count <= maxBytes else { throw ImportError.tooLarge }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        var archive: RulesArchive
        do { archive = try d.decode(RulesArchive.self, from: data) }
        catch { throw ImportError.invalid(String(describing: error)) }
        guard archive.version <= currentVersion else { throw ImportError.unsupportedVersion(archive.version) }
        for group in archive.hostGroups ?? [] {
            if !group.isWellFormed {
                throw ImportError.invalid("host group “\(group.name)” has too many or unreadable entries")
            }
        }
        for group in archive.portGroups ?? [] {
            if group.entries.count > PortGroup.maxEntries || group.entries.contains(where: { !PortGroup.isValid($0) }) {
                throw ImportError.invalid("port group “\(group.name)” has too many or unreadable entries")
            }
        }
        let schedules = archive.schedules ?? []
        if schedules.count > maxSchedules || schedules.contains(where: { !$0.isWellFormed }) {
            throw ImportError.invalid("too many or unreadable schedules")
        }
        archive.rules = archive.rules.map { var rule = $0; rule.sectionScheduleID = nil; return rule }
        let groupIDs = Set(archive.groups.map(\.id))
        for rule in archive.rules {
            if let issue = RuleValidator.validate(rule).first { throw ImportError.invalid("rule “\(rule.displayName())”: \(issue)") }
            if !groupIDs.contains(rule.groupID) { throw ImportError.invalid("rule “\(rule.displayName())” refers to a missing group") }
        }
        return archive
    }
}

public enum RuleValidator {
    public static func validate(_ rule: Rule) -> [String] {
        var issues: [String] = []
        switch rule.condition.server {
        case .host(let h): if !DomainName.isValid(h) { issues.append("“\(h)” is not a valid host name") }
        case .domain(let d): if !DomainName.isValid(d) { issues.append("“\(d)” is not a valid domain") }
        case .regex(let pattern): if !HostRegex.isValid(pattern) { issues.append("“\(pattern)” is not a valid regular expression (at most \(HostRegex.maxPatternLength) characters)") }
        case .unsupported(let kind, _): issues.append("this version of eNGF does not know the server kind “\(kind)”")
        case .any, .cidr, .group, .network: break
        }
        if rule.action == .pass, rule.extras?.isEmpty != false { issues.append("a rule that only continues needs something to do") }
        if rule.scheduledAction == .pass || (rule.scheduledAction != nil && rule.action == .pass) {
            issues.append("a rule cannot switch to or from only continuing on a schedule")
        }
        if case .range(let lo, let hi) = rule.condition.port, lo > hi { issues.append("port range \(lo) to \(hi) is reversed") }
        if case .single(let p) = rule.condition.port, p == 0 { issues.append("port 0 is not valid") }
        if let problem = rule.routeVia?.problem { issues.append(problem) }
        return issues
    }
}

public enum BlocklistParser {
    public struct Result: Sendable, Equatable {
        public var entries: BlocklistEntries
        public var rejectedLines: Int
        public var duplicates: Int
        public var isOverLimit = false
        public var refreshInterval: TimeInterval? = nil
        public var etag: String? = nil
        public var lastModified: String? = nil
    }
    public static let maxBytes = FilterLimits.listBytes
    public static let maxEntries = FilterLimits.entriesParsedPerList

    static let hostsFileLocalNames: Set<String> = ["localhost", "localhost.localdomain", "local", "broadcasthost",
                                                   "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
                                                   "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"]
    static let hostsFileTargets: Set<String> = ["0.0.0.0", "127.0.0.1", "::1", "::", "255.255.255.255", "fe80::1%lo0", "ff00::0",
                                                "ff02::1", "ff02::2", "ff02::3"]

    public static func parse(_ text: String, maxEntries: Int = BlocklistParser.maxEntries, csvColumn: Int? = nil) -> Result {
        var seen = Set<String>(), entries: [BlocklistEntry] = [], rejected = 0, dupes = 0
        for rawLine in text.split(whereSeparator: \.isNewline) {
            if let column = csvColumn {
                let csvFields = rawLine.split(separator: ",", omittingEmptySubsequences: false)
                guard column < csvFields.count else { rejected += 1; continue }
                var value = csvFields[column].trimmingCharacters(in: .whitespaces)
                value = value.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                guard !value.isEmpty else { continue }
                if value.hasPrefix("#") { continue }
                guard value.contains(".") || value.contains("://") else { rejected += 1; continue }
                guard let entry = BlocklistEntry(value) else { rejected += 1; continue }
                guard seen.insert(entry.value).inserted else { dupes += 1; continue }
                if entries.count == maxEntries {
                    return Result(entries: BlocklistEntries(entries), rejectedLines: rejected, duplicates: dupes, isOverLimit: true)
                }
                entries.append(entry)
                continue
            }
            var fields = rawLine.split(whereSeparator: { $0 == " " || $0 == "\t" })
            if let first = fields.first?.first, first == "!" || first == "[" { continue }
            if let comment = fields.firstIndex(where: { $0.hasPrefix("#") }) { fields.removeSubrange(comment...) }
            guard !fields.isEmpty else { continue }
            if fields.contains(where: { $0.contains("#") }) { rejected += 1; continue }
            let candidates: [String]
            if fields.count >= 2, hostsFileTargets.contains(String(fields[0])) {
                candidates = fields.dropFirst().filter { !hostsFileLocalNames.contains($0.lowercased()) }.map { String($0) }
                if candidates.isEmpty { continue }
            } else if fields.count == 1 {
                candidates = [adblockDomain(fields[0]).map { "*." + $0 } ?? String(fields[0])]
            } else { rejected += 1; continue }
            var invalid = false
            for candidate in candidates {
                guard let entry = BlocklistEntry(candidate) else { invalid = true; continue }
                guard seen.insert(entry.value).inserted else { dupes += 1; continue }
                if entries.count == maxEntries {
                    return Result(entries: BlocklistEntries(entries), rejectedLines: rejected, duplicates: dupes, isOverLimit: true)
                }
                entries.append(entry)
            }
            if invalid { rejected += 1 }
        }
        return Result(entries: BlocklistEntries(entries), rejectedLines: rejected, duplicates: dupes)
    }

    private static func adblockDomain(_ field: Substring) -> String? {
        guard field.hasPrefix("||"), field.hasSuffix("^") else { return nil }
        let domain = field.dropFirst(2).dropLast()
        return domain.isEmpty || domain.contains(where: { "/^$*|".contains($0) }) ? nil : String(domain)
    }
}
