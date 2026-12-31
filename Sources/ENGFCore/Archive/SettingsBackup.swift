import ENGFRust
import Foundation

public struct SettingsBackup: Codable, Sendable {
    public static let currentVersion = 1
    public static let maxBytes = 256 * 1024 * 1024
    public static let keys = [
        StoreKey.activeProfileID, StoreKey.ruleSeparators, StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder, StoreKey.separatorPlaces,
        StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules, StoreKey.hostsProfiles, StoreKey.customAlertRules,
        StoreKey.detectionPolicies, StoreKey.logFilters, StoreKey.appleServicesOffered, StoreKey.trackerListOffered,
        StoreKey.ruleSubscriptions,
    ]

    public var version: Int
    public var createdAt: Date
    public var groups: [RuleGroup]
    public var rules: [Rule]
    public var appGroups: [AppGroup]
    public var profiles: [Profile]
    public var blocklists: [Blocklist]
    public var settings: AppSettings
    public var values: [String: String]

    public init(createdAt: Date = Date(), groups: [RuleGroup], rules: [Rule], appGroups: [AppGroup], profiles: [Profile],
                blocklists: [Blocklist], settings: AppSettings, values: [String: String]) {
        self.version = Self.currentVersion; self.createdAt = createdAt; self.groups = groups; self.rules = rules
        self.appGroups = appGroups; self.profiles = profiles; self.blocklists = blocklists; self.settings = settings; self.values = values
    }

    public enum ReadError: Error, Equatable, LocalizedError {
        case tooLarge, newer, invalid(String)
        public var errorDescription: String? {
            switch self {
            case .tooLarge: tr("The file is too large to be a backup.")
            case .newer: tr("This backup was made by a newer version of eNGF.")
            case .invalid(let reason): tr("The backup is not valid: \(reason)")
            }
        }
    }

    public func encoded() throws -> Data { try ArchiveFile(self).written }

    public static func decode(_ data: Data) throws -> SettingsBackup {
        do {
            let file = try ArchiveFile.read(.backup, data)
            var backup = try file.known(SettingsBackup.self)
            file.fill(&backup)
            return backup
        } catch let refusal as ArchiveFile.Refusal { throw ReadError(refusal) }
    }
}

extension SettingsBackup.ReadError {
    init(_ refusal: ArchiveFile.Refusal) {
        self = switch refusal {
        case .tooLarge: .tooLarge
        case .newer: .newer
        case .unreadable: .invalid(tr("it could not be read"))
        case .invalid(let reason): .invalid(reason)
        }
    }
}

public extension AppSettings {
    private enum Together: UInt8 { case restored, shared, everything, synced }

    private static func together(_ how: Together, _ file: AppSettings, _ local: AppSettings) -> AppSettings? {
        guard let file = try? JSONEncoder().encode(file), let local = try? JSONEncoder().encode(local) else { return nil }
        let result = file.withUnsafeBytes { file in
            local.withUnsafeBytes { local in
                let (one, other) = (file.bindMemory(to: UInt8.self), local.bindMemory(to: UInt8.self))
                return WireReader.filled(room: 16_384) { engf_settings_together(how.rawValue, false, one.baseAddress, one.count, other.baseAddress, other.count, $0, $1) }
            }
        }
        return try? JSONDecoder().decode(AppSettings.self, from: Data(result))
    }

    func keepingLocal(from local: AppSettings) -> AppSettings { Self.together(.restored, self, local) ?? local }

    func synced(with local: AppSettings) -> AppSettings { Self.together(.synced, self, local) ?? local }

    var forSharing: AppSettings { Self.together(.shared, self, AppSettings()) ?? AppSettings() }

    func takingEverything(from file: AppSettings) -> AppSettings { Self.together(.everything, file, self) ?? self }

    func deniedProgramsLeftOut(of file: AppSettings) -> Int? {
        guard let file = try? JSONEncoder().encode(file), let taken = try? JSONEncoder().encode(self) else { return nil }
        let count = file.withUnsafeBytes { file in
            taken.withUnsafeBytes { taken in
                engf_settings_left_out(file.bindMemory(to: UInt8.self).baseAddress, file.count, taken.bindMemory(to: UInt8.self).baseAddress, taken.count)
            }
        }
        return count >= 0 ? count : nil
    }
}
