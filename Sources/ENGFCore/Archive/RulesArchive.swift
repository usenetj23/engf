import Foundation

public struct RulesArchive: Codable, Sendable, Equatable {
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
        version = 1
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

    public enum ImportError: Error, Equatable, LocalizedError {
        case tooLarge, unsupportedVersion(Int), invalid(String)
        public var errorDescription: String? {
            switch self {
            case .tooLarge: tr("The file is too large to be a rules export.")
            case .unsupportedVersion(let v): tr("This rules file uses format version \(v), which this version of eNGF does not understand.")
            case .invalid(let m): tr("The rules file is not valid: \(m)")
            }
        }
    }

    public func encoded() throws -> Data { try ArchiveFile(self).written }

    private static func whatCannotBeRead(_ data: Data) -> String {
        let reader = JSONDecoder()
        reader.dateDecodingStrategy = .iso8601
        do { _ = try reader.decode(RulesArchive.self, from: data) } catch { return String(describing: error) }
        return tr("it could not be read")
    }

    public static func decode(_ data: Data) throws -> RulesArchive {
        do {
            var archive = try ArchiveFile.read(.rules, data).known(RulesArchive.self)
            archive.rules = RuleTightening.withoutDoubles(archive.rules)
            return archive
        } catch let refusal as ArchiveFile.Refusal {
            throw switch refusal {
            case .tooLarge: ImportError.tooLarge
            case .newer(let version): ImportError.unsupportedVersion(version)
            case .unreadable: ImportError.invalid(whatCannotBeRead(data))
            case .invalid(let reason): ImportError.invalid(reason)
            }
        }
    }
}
