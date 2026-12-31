import ENGFRust
import Foundation

public enum ConfigurationSource: String, Sendable, Codable, Hashable, CaseIterable {
    case app, commandLine, shortcuts, sync, restore, rollback, quit

    public var title: String {
        switch self {
        case .app: "eNGF"
        case .commandLine: tr("Command line")
        case .shortcuts: tr("Shortcuts")
        case .sync: tr("Sync")
        case .restore: tr("Restore##source")
        case .rollback: tr("Roll back")
        case .quit: tr("At quit")
        }
    }

    public static func titles(_ sources: [ConfigurationSource]) -> String {
        let set = Set(sources)
        return allCases.filter(set.contains).map(\.title).joined(separator: ", ")
    }
}

public enum ConfigurationVersions {
    public static let retention = ConfigurationRetention(count: 200, maxAge: 90 * 86_400, minimumKept: 20)
    static let prefix = "Version "
    public static let noteLimit = 200

    public static func library(folder: URL, retention: ConfigurationRetention = retention) -> ConfigurationSnapshots {
        ConfigurationSnapshots(folder: folder, prefix: prefix, retention: retention)
    }

    public static func version(of backup: SettingsBackup, sources: [ConfigurationSource], note: String?, now: Date,
                               id: UUID = UUID()) -> ConfigurationSnapshot {
        var kept = backup
        let file = try? ArchiveFile(backup)
        let omitted = file?.leftOut ?? [:]
        for index in kept.blocklists.indices where omitted[kept.blocklists[index].id] != nil { kept.blocklists[index].entries = [] }
        let ordered = ConfigurationSource.allCases.filter(Set(sources).contains)
        let trimmed = note.map { String($0.trimmingCharacters(in: .whitespacesAndNewlines).prefix(noteLimit)) }
        return ConfigurationSnapshot(id: id, name: Localization.inEnglish { ConfigurationSource.titles(ordered) }, createdAt: now, backup: kept,
                                     source: ordered.isEmpty ? [.app] : ordered, note: trimmed?.isEmpty == false ? trimmed : nil,
                                     fingerprint: file?.fingerprint, omittedEntries: omitted.isEmpty ? nil : omitted)
    }

    public static func filled(_ snapshot: ConfigurationSnapshot, from current: SettingsBackup) -> SettingsBackup {
        var backup = snapshot.backup
        guard let omitted = snapshot.omittedEntries else { return backup }
        let now = Dictionary(current.blocklists.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for index in backup.blocklists.indices {
            let id = backup.blocklists[index].id
            guard let digest = omitted[id] else { continue }
            if let list = now[id], ConfigurationFingerprint.entryDigest(list.entries) == digest {
                backup.blocklists[index].entries = list.entries
            } else {
                backup.blocklists[index].checkedAt = nil
                backup.blocklists[index].etag = nil
                backup.blocklists[index].lastModified = nil
            }
        }
        return backup
    }

    public static func dailyDigest(_ headers: [ConfigurationSnapshot.Header], in interval: DateInterval,
                                   calendar: Calendar = .current) -> [ConfigurationDayDigest] {
        var days: [Date: (count: Int, sources: Set<ConfigurationSource>)] = [:]
        for header in headers where header.isAutomatic && header.createdAt >= interval.start && header.createdAt < interval.end {
            let day = calendar.startOfDay(for: header.createdAt)
            days[day, default: (0, [])].count += 1
            days[day]?.sources.formUnion(header.source ?? [])
        }
        return days.keys.sorted().map { day in
            let entry = days[day] ?? (0, [])
            return ConfigurationDayDigest(day: day, versions: entry.count, sources: ConfigurationSource.allCases.filter(entry.sources.contains))
        }
    }
}

public struct ConfigurationDayDigest: Sendable, Hashable {
    public var day: Date
    public var versions: Int
    public var sources: [ConfigurationSource]
    public init(day: Date, versions: Int, sources: [ConfigurationSource]) { self.day = day; self.versions = versions; self.sources = sources }
}

public enum ConfigurationFingerprint {
    public static let protectionKeys = [StoreKey.mode, StoreKey.filterEnabled, StoreKey.monitorOnly, StoreKey.lockdown]

    public static func entryDigest(_ entries: BlocklistEntries) -> String { ArchiveFile.digest(of: entries) }

    public static func of(_ backup: SettingsBackup) -> String? { try? ArchiveFile(backup).fingerprint }
    public static func of(_ snapshot: ConfigurationSnapshot) -> String? { try? ArchiveFile(snapshot).fingerprint }
}

public struct ConfigurationVersionDebouncer: Sendable, Equatable {
    public struct Burst: Sendable, Equatable {
        public var first: Date
        public var last: Date
        public var sources: [ConfigurationSource]
        public var notes: [String]
    }

    public private(set) var first: Date?
    public private(set) var last: Date?
    private var tags: [Tag] = []

    private struct Tag: Sendable, Equatable {
        var source: ConfigurationSource
        var note: String?
        var at: Date

        func isOfBurst(from first: Date) -> Bool { engf_version_is_of_burst(at.timeIntervalSinceReferenceDate, first.timeIntervalSinceReferenceDate) }
    }

    public init() {}

    public var isPending: Bool { first != nil }

    public var deadline: Date? {
        guard let first, let last else { return nil }
        return Date(timeIntervalSinceReferenceDate: engf_version_due(first.timeIntervalSinceReferenceDate, last.timeIntervalSinceReferenceDate))
    }

    public mutating func note(at date: Date) {
        if first == nil { first = date; tags.removeAll { !$0.isOfBurst(from: date) } }
        last = max(last ?? date, date)
    }

    public mutating func tag(_ source: ConfigurationSource, note: String? = nil, at date: Date) {
        if first == nil { tags.removeAll { !$0.isOfBurst(from: date) } }
        tags.append(Tag(source: source, note: note, at: date))
    }

    public func isDue(at date: Date) -> Bool { deadline.map { date >= $0 } ?? false }

    public mutating func take(at date: Date) -> Burst? {
        guard isDue(at: date) else { return nil }
        return flush()
    }

    public mutating func flush() -> Burst? {
        guard let first, let last else { return nil }
        let window = tags.filter { $0.isOfBurst(from: first) }
        let sources = Set(window.map(\.source))
        var notes: [String] = []
        for note in window.compactMap(\.note) where !notes.contains(note) { notes.append(note) }
        self = ConfigurationVersionDebouncer()
        return Burst(first: first, last: last, sources: sources.isEmpty ? [.app] : ConfigurationSource.allCases.filter(sources.contains),
                     notes: notes)
    }
}
