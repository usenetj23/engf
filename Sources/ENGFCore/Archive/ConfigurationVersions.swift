import Foundation

public enum ConfigurationSource: String, Sendable, Codable, Hashable, CaseIterable {
    case app, commandLine, shortcuts, sync, restore, rollback, quit

    public var title: String {
        switch self {
        case .app: "eNGF"
        case .commandLine: "Command line"
        case .shortcuts: "Shortcuts"
        case .sync: "Sync"
        case .restore: "Restore"
        case .rollback: "Roll back"
        case .quit: "At quit"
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
        var omitted: [UUID: String] = [:]
        for index in kept.blocklists.indices where isFeed(kept.blocklists[index].source) {
            omitted[kept.blocklists[index].id] = ConfigurationFingerprint.entryDigest(kept.blocklists[index].entries)
            kept.blocklists[index].entries = []
        }
        let ordered = ConfigurationSource.allCases.filter(Set(sources).contains)
        let trimmed = note.map { String($0.trimmingCharacters(in: .whitespacesAndNewlines).prefix(noteLimit)) }
        return ConfigurationSnapshot(id: id, name: ConfigurationSource.titles(ordered), createdAt: now, backup: kept,
                                     source: ordered.isEmpty ? [.app] : ordered, note: trimmed?.isEmpty == false ? trimmed : nil,
                                     fingerprint: ConfigurationFingerprint.of(backup), omittedEntries: omitted.isEmpty ? nil : omitted)
    }

    static func isFeed(_ source: BlocklistSource) -> Bool {
        switch source {
        case .remote, .builtIn: true
        case .imported: false
        }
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

    public static func entryDigest(_ entries: BlocklistEntries) -> String {
        ConfigurationWatch.digest(of: Data(entries.map(\.value).sorted().joined(separator: "\n").utf8))
    }

    public static func of(_ backup: SettingsBackup, omitted: [UUID: String] = [:]) -> String {
        ConfigurationWatch.digest(of: canonical((try? ConfigurationSnapshots.encoder.encode(normalized(backup, omitted: omitted))) ?? Data()))
    }

    static func canonical(_ data: Data) -> Data {
        guard let object = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else { return data }
        return serialized(sortedArrays(object))
    }

    static func serialized(_ object: Any) -> Data {
        (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed])) ?? Data()
    }

    private static func sortedArrays(_ object: Any) -> Any {
        if let dictionary = object as? [String: Any] { return dictionary.mapValues(sortedArrays) }
        guard let array = object as? [Any] else { return object }
        return array.map(sortedArrays).map { (String(decoding: serialized($0), as: UTF8.self), $0) }.sorted { $0.0 < $1.0 }.map(\.1)
    }

    public static func of(_ snapshot: ConfigurationSnapshot) -> String {
        of(snapshot.backup, omitted: snapshot.omittedEntries ?? [:])
    }

    struct Normalized: Encodable {
        var backup: SettingsBackup
        var entries: [String: String]
    }

    static func normalized(_ source: SettingsBackup, omitted: [UUID: String]) -> Normalized {
        var backup = source
        backup.createdAt = Date(timeIntervalSince1970: 0)
        backup.rules = backup.rules.map { rule in
            var rule = rule
            rule.matchCount = 0; rule.lastMatchedAt = nil; rule.sectionScheduleID = nil
            return rule
        }.sorted { $0.id.uuidString < $1.id.uuidString }
        backup.groups.sort { $0.id.uuidString < $1.id.uuidString }
        backup.appGroups.sort { $0.id.uuidString < $1.id.uuidString }
        backup.profiles.sort { $0.id.uuidString < $1.id.uuidString }
        var entries: [String: String] = [:]
        backup.blocklists = backup.blocklists.map { list in
            var list = list
            entries[list.id.uuidString] = omitted[list.id] ?? entryDigest(list.entries)
            list.entries = []; list.blockedToday = 0; list.updatedAt = Date(timeIntervalSince1970: 0); list.checkedAt = nil
            list.lastError = nil; list.skippedLines = nil; list.etag = nil; list.lastModified = nil
            return list
        }.sorted { $0.id.uuidString < $1.id.uuidString }
        backup.settings.reportLastRun = nil
        backup.settings.alertsClearedAt = nil
        backup.settings.replaceSecrets { _, _ in "" }
        return Normalized(backup: backup, entries: entries)
    }
}

public struct ConfigurationVersionDebouncer: Sendable, Equatable {
    public static let quiet: TimeInterval = 5
    public static let longest: TimeInterval = 60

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
    }

    public init() {}

    public var isPending: Bool { first != nil }

    public var deadline: Date? {
        guard let first, let last else { return nil }
        return min(last.addingTimeInterval(Self.quiet), first.addingTimeInterval(Self.longest))
    }

    public mutating func note(at date: Date) {
        if first == nil { first = date; tags.removeAll { $0.at < date.addingTimeInterval(-Self.quiet) } }
        last = max(last ?? date, date)
    }

    public mutating func tag(_ source: ConfigurationSource, note: String? = nil, at date: Date) {
        if first == nil { tags.removeAll { $0.at < date.addingTimeInterval(-Self.quiet) } }
        tags.append(Tag(source: source, note: note, at: date))
    }

    public func isDue(at date: Date) -> Bool { deadline.map { date >= $0 } ?? false }

    public mutating func take(at date: Date) -> Burst? {
        guard isDue(at: date) else { return nil }
        return flush()
    }

    public mutating func flush() -> Burst? {
        guard let first, let last else { return nil }
        let window = tags.filter { $0.at >= first.addingTimeInterval(-Self.quiet) }
        let sources = Set(window.map(\.source))
        var notes: [String] = []
        for note in window.compactMap(\.note) where !notes.contains(note) { notes.append(note) }
        self = ConfigurationVersionDebouncer()
        return Burst(first: first, last: last, sources: sources.isEmpty ? [.app] : ConfigurationSource.allCases.filter(sources.contains),
                     notes: notes)
    }
}
