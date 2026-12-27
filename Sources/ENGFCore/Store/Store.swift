import Foundation
import os

let storeLog = Logger(subsystem: "io.github.usenetj23.engf.app", category: "store")

public struct StoreSnapshot: Sendable {
    public var groups: [RuleGroup] = []
    public var rules: [Rule] = []
    public var appGroups: [AppGroup] = []
    public var profiles: [Profile] = []
    public var blocklists: [Blocklist] = []
    public var connections: [Connection] = []
    public var trafficRows: [TrafficLedger.Row] = []
    public var skippedRows = 0
    public var skippedConnections = 0
    public init() {}
}

public enum StoreKey {
    public static let appSettings = "appSettings"
    public static let mode = "mode"
    public static let activeProfileID = "activeProfileID"
    public static let filterEnabled = "filterEnabled"
    public static let monitorOnly = "monitorOnly"
    public static let blockedTodayStart = "blockedTodayStart"
    public static let flowTrafficSince = "flowTrafficSince"
    public static let flowCountsSince = "flowCountsSince"
    public static let bootTime = "bootTime"
    public static let endedRules = "endedRules"
    public static let appleServicesOffered = "appleServicesOffered"
    public static let flawLists = "flawLists"
    public static let nvd = "nvd"
    public static let threatIntelCache = "threatIntelCache"
    public static let ruleSeparators = "ruleSeparators"
    public static let evaluationOrder = "evaluationOrder"
    public static let savedEvaluationOrder = "savedEvaluationOrder"
    public static let separatorPlaces = "separatorPlaces"
    public static let hostGroups = "hostGroups"
    public static let portGroups = "portGroups"
    public static let schedules = "schedules"
    public static let hostsProfiles = "hostsProfiles"
    public static let hostsOriginal = "hostsOriginal"
    public static let pause = "pause"
    public static let lockdown = "lockdown"
    public static let revertWindow = "revertWindow"
    public static let aiSeenContacts = "aiSeenContacts"
    public static let programCountries = "programCountries"
    public static let newApps = "newApps"
    public static let customAlertRules = "customAlertRules"
    public static let handledCriticalAlerts = "handledCriticalAlerts"
    public static let evidenceGaps = "evidenceGaps"
    public static let lanBaseline = "lanBaseline"
    public static let dohList = "dohList"
    public static let ruleSubscriptions = "ruleSubscriptions"
    public static let ruleSubscriptionChecks = "ruleSubscriptionChecks"
    public static let tripwireCanaries = "tripwireCanaries"
    public static let trackerListOffered = "trackerListOffered"
    public static let profileNetworks = "profileNetworks"
    public static let syncTombstones = "syncTombstones"
    public static let syncMergedRules = "syncMergedRules"
    public static let syncDismissed = "syncDismissed"
    public static let syncSealedSeen = "syncSealedSeen"
    public static let networkFallbackOffered = "networkFallbackOffered"
    public static let loginSession = "loginSession"
    public static let volumeBaselines = "volumeBaselines"
    public static let alertFeedback = "alertFeedback"
    public static let findingReviews = "findingReviews"
    public static let offenseLedger = "offenseLedger"
    public static let detectionPolicies = "detectionPolicies"
    public static let handledReactions = "handledReactions"
    public static let recordedFindings = "recordedFindings"
    public static let unsentFindings = "unsentFindings"
    public static let mcpFingerprints = "mcpFingerprints"
    public static let launchItems = "launchItems"
    public static let logFilters = "logFilters"
}

public actor Store {
    public enum Location: Sendable {
        case memory
        case file(URL)
    }

    static let migrations: [[StaticString]] = [
        [
            "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            "CREATE TABLE rule_groups (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE TABLE rules (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, sort_order INTEGER NOT NULL, enabled INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE INDEX rules_group ON rules(group_id)",
            "CREATE TABLE app_groups (id TEXT PRIMARY KEY, json BLOB NOT NULL)",
            "CREATE TABLE profiles (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE TABLE blocklists (id TEXT PRIMARY KEY, sort_order INTEGER NOT NULL, enabled INTEGER NOT NULL, json BLOB NOT NULL)",
            "CREATE TABLE blocklist_entries (list_id TEXT NOT NULL REFERENCES blocklists(id) ON DELETE CASCADE, value TEXT NOT NULL, PRIMARY KEY (list_id, value)) WITHOUT ROWID",
            "CREATE TABLE connections (id TEXT PRIMARY KEY, app_id TEXT NOT NULL, host TEXT NOT NULL, country_code TEXT, action TEXT NOT NULL, connection_count INTEGER NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, last_seen REAL NOT NULL, json BLOB NOT NULL)",
            "CREATE INDEX connections_last_seen ON connections(last_seen)",
            "CREATE TABLE traffic_buckets (resolution INTEGER NOT NULL, bucket_start INTEGER NOT NULL, app_id TEXT NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, connections INTEGER NOT NULL, denied INTEGER NOT NULL, PRIMARY KEY (resolution, bucket_start, app_id)) WITHOUT ROWID",
            "CREATE TABLE apps (id TEXT PRIMARY KEY, json BLOB NOT NULL)",
        ],
        [
            "CREATE TABLE connection_log (seq INTEGER PRIMARY KEY, at REAL NOT NULL, app_id TEXT NOT NULL, app_name TEXT NOT NULL, action TEXT NOT NULL, host TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL, direction TEXT NOT NULL, interface TEXT NOT NULL, country TEXT NOT NULL, reason TEXT NOT NULL)",
            "CREATE INDEX connection_log_at ON connection_log(at)",
        ],
        [
            "ALTER TABLE connection_log ADD COLUMN pid INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE connection_log ADD COLUMN local_port INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE connection_log ADD COLUMN rule_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE connection_log ADD COLUMN bundle_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE connection_log ADD COLUMN path TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE connection_log ADD COLUMN signature TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE connection_log ADD COLUMN user_id INTEGER NOT NULL DEFAULT -1",
        ],
        [
            "ALTER TABLE connection_log ADD COLUMN started_by TEXT NOT NULL DEFAULT ''",
        ],
        [
            "CREATE INDEX connection_log_app_host ON connection_log(app_id, host)",
        ],
        [
            "CREATE TABLE evidence (id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, at REAL NOT NULL, size INTEGER NOT NULL, sealed BLOB NOT NULL)",
            "CREATE INDEX evidence_finding ON evidence(finding_id)",
            "CREATE TABLE tls_posture (app_id TEXT NOT NULL, day INTEGER NOT NULL, hellos INTEGER NOT NULL, legacy INTEGER NOT NULL, tls13 INTEGER NOT NULL, post_quantum INTEGER NOT NULL, ech INTEGER NOT NULL, PRIMARY KEY (app_id, day)) WITHOUT ROWID",
        ],
        [
            "ALTER TABLE connection_log ADD COLUMN route_kind TEXT",
            "ALTER TABLE connection_log ADD COLUMN route_target TEXT",
            "ALTER TABLE connection_log ADD COLUMN route_rule_id TEXT",
        ],
        [
            "CREATE TABLE flow_traffic (resolution INTEGER NOT NULL, bucket_start INTEGER NOT NULL, flow INTEGER NOT NULL, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, PRIMARY KEY (resolution, bucket_start, flow)) WITHOUT ROWID",
        ],
        [
            "ALTER TABLE flow_traffic ADD COLUMN opened INTEGER NOT NULL DEFAULT 0",
        ],
        [
            "ALTER TABLE connections ADD COLUMN layout INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE connections ADD COLUMN app BLOB",
            "ALTER TABLE connections ADD COLUMN endpoint_host TEXT",
            "ALTER TABLE connections ADD COLUMN ip TEXT",
            "ALTER TABLE connections ADD COLUMN port INTEGER",
            "ALTER TABLE connections ADD COLUMN transport TEXT",
            "ALTER TABLE connections ADD COLUMN geo BLOB",
            "ALTER TABLE connections ADD COLUMN on_local_subnet INTEGER",
            "ALTER TABLE connections ADD COLUMN on_link INTEGER",
            "ALTER TABLE connections ADD COLUMN on_broadcast INTEGER",
            "ALTER TABLE connections ADD COLUMN local_port INTEGER",
            "ALTER TABLE connections ADD COLUMN direction TEXT",
            "ALTER TABLE connections ADD COLUMN interface BLOB",
            "ALTER TABLE connections ADD COLUMN state TEXT",
            "ALTER TABLE connections ADD COLUMN sent INTEGER",
            "ALTER TABLE connections ADD COLUMN received INTEGER",
            "ALTER TABLE connections ADD COLUMN first_seen REAL",
            "ALTER TABLE connections ADD COLUMN established_at REAL",
            "ALTER TABLE connections ADD COLUMN is_live INTEGER",
            "ALTER TABLE connections ADD COLUMN pid INTEGER",
            "ALTER TABLE connections ADD COLUMN verdict BLOB",
            "ALTER TABLE connections ADD COLUMN identified BLOB",
            "ALTER TABLE connections ADD COLUMN route BLOB",
            "CREATE TRIGGER connections_layout_stale AFTER UPDATE OF json ON connections WHEN NEW.layout = OLD.layout BEGIN UPDATE connections SET layout = 0 WHERE id = NEW.id; END",
        ],
        [
            "ALTER TABLE connection_log ADD COLUMN started_chain TEXT NOT NULL DEFAULT ''",
        ],
    ]

    public static var latestSchemaVersion: Int { migrations.count }

    let db: SQLiteDatabase
    private var routeJournal: [(change: Int, seq: Int64)] = []
    private var routeChanges = 0
    private var logRemovals = 0
    static let routeJournalLimit = 4_096
    public nonisolated let url: URL?
    let encoder: JSONEncoder = {
        let e = JSONEncoder(); e.dateEncodingStrategy = .secondsSince1970; e.outputFormatting = [.sortedKeys]; return e
    }()
    let decoder: JSONDecoder = {
        let d = JSONDecoder(); d.dateDecodingStrategy = .secondsSince1970; return d
    }()

    public init(location: Location) throws {
        switch location {
        case .memory:
            db = try SQLiteDatabase(path: ":memory:")
            url = nil
        case .file(let fileURL):
            try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            db = try SQLiteDatabase(path: fileURL.path)
            url = fileURL
            Self.removeUnfinishedCopies(beside: fileURL)
            let mode = try db.query("PRAGMA journal_mode = WAL", []) { $0.text(0) }.first ?? ""
            if mode.lowercased() == "wal" {
                try db.execute("PRAGMA synchronous = NORMAL")
            } else {
                storeLog.notice("The database keeps journal mode \(mode, privacy: .public); writes are fully synchronous")
                try db.execute("PRAGMA synchronous = FULL")
            }
            _ = try db.query("PRAGMA journal_size_limit = 67108864", []) { $0.int(0) }
        }
        try db.execute("PRAGMA foreign_keys = ON")
        try Self.migrate(db)
    }

    public static func defaultURL() -> URL { AccountHome.dataFolder.appendingPathComponent("engf.sqlite") }

    private static func migrate(_ db: SQLiteDatabase) throws {
        let current = try db.userVersion
        guard current < migrations.count else { return }
        for version in current..<migrations.count {
            try db.transaction {
                for stmt in migrations[version] { try db.execute(stmt) }
                try db.setUserVersion(version + 1)
            }
        }
    }

    public var schemaVersion: Int { (try? db.userVersion) ?? 0 }

    public func setting(_ key: String) throws -> String? {
        try db.query("SELECT value FROM settings WHERE key = ?", [.text(key)]) { $0.text(0) }.first
    }

    public func setSetting(_ key: String, _ value: String) throws {
        try db.run("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   [.text(key), .text(value)])
    }

    public func loadAppSettings() throws -> AppSettings { try readAppSettings().settings }

    public struct SettingsRead: Sendable {
        public var settings: AppSettings
        public var unreadable = false
        public var restored = false
    }

    public func readAppSettings() throws -> SettingsRead {
        let key = StoreKey.appSettings
        if let copy = try setting(Self.unreadableKey(key)), let settings = try? decoder.decode(AppSettings.self, from: Data(copy.utf8)) {
            try restoreSetAside(key)
            return SettingsRead(settings: settings, restored: true)
        }
        guard let s = try setting(key) else { return SettingsRead(settings: AppSettings()) }
        do {
            return SettingsRead(settings: try decoder.decode(AppSettings.self, from: Data(s.utf8)))
        } catch {
            storeLog.error("Saved settings could not be read: \(String(describing: error), privacy: .public)")
            try setAside(key)
            return SettingsRead(settings: AppSettings(), unreadable: true)
        }
    }

    public static func unreadableKey(_ key: String) -> String { key + ".unreadable" }

    public func setAside(_ key: String) throws {
        try db.run("INSERT INTO settings (key, value) SELECT ?2, value FROM settings WHERE key = ?1 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   [.text(key), .text(Self.unreadableKey(key))])
    }

    public func restoreSetAside(_ key: String) throws {
        try db.transaction {
            try db.run("INSERT INTO settings (key, value) SELECT ?1, value FROM settings WHERE key = ?2 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                       [.text(key), .text(Self.unreadableKey(key))])
            try db.run("DELETE FROM settings WHERE key = ?", [.text(Self.unreadableKey(key))])
        }
    }

    public func dropSetAside(_ key: String) throws {
        try db.run("DELETE FROM settings WHERE key = ?", [.text(Self.unreadableKey(key))])
    }

    public func saveAppSettings(_ settings: AppSettings) throws {
        try setSetting(StoreKey.appSettings, String(decoding: try encoder.encode(settings), as: UTF8.self))
    }

    public func compact() throws {
        try db.execute("VACUUM")
        try db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    }

    public func loadSnapshot(connectionsSince: Date = .distantPast) throws -> StoreSnapshot {
        var s = try loadConfiguration()
        s.connections = try loadConnections(since: connectionsSince, skipped: &s.skippedConnections)
        s.trafficRows = try db.query("SELECT resolution, bucket_start, app_id, bytes_in, bytes_out, connections, denied FROM traffic_buckets", []) { r in
            TrafficLedger.Row(resolution: TrafficResolution(rawValue: Int(r.int(0))) ?? .minute, bucketStart: Int(r.int(1)), appID: r.text(2),
                              cell: .init(bytesIn: UInt64(max(0, r.int(3))), bytesOut: UInt64(max(0, r.int(4))), connections: Int(r.int(5)), denied: Int(r.int(6))))
        }
        return s
    }

    func loadConfiguration() throws -> StoreSnapshot {
        var s = StoreSnapshot()
        func rows<T: Decodable>(_ sql: StaticString, _ type: T.Type, _ kind: String) throws -> [T] {
            try db.query(sql, []) { row -> T? in
                do { return try decoder.decode(T.self, from: row.data(0)) }
                catch {
                    storeLog.error("Skipping undecodable \(kind, privacy: .public) row: \(String(describing: error), privacy: .public)")
                    return nil
                }
            }.compactMap { item in
                if item == nil { s.skippedRows += 1 }
                return item
            }
        }
        s.groups = try rows("SELECT json FROM rule_groups ORDER BY sort_order, rowid", RuleGroup.self, "rule group")
        s.rules = try rows("SELECT json FROM rules ORDER BY group_id, sort_order, rowid", Rule.self, "rule")
        s.appGroups = try rows("SELECT json FROM app_groups ORDER BY rowid", AppGroup.self, "application group")
        s.profiles = try rows("SELECT json FROM profiles ORDER BY sort_order, rowid", Profile.self, "profile")
        var lists = try rows("SELECT json FROM blocklists ORDER BY sort_order, rowid", Blocklist.self, "blocklist")
        for i in lists.indices {
            let id = lists[i].id.uuidString
            var entries = BlocklistEntries.Builder()
            _ = try db.query("SELECT value FROM blocklist_entries WHERE list_id = ? ORDER BY value", [.text(id)]) { row in BlocklistEntry(row.text(0)).map { entries.add($0) } }
            lists[i].entries = entries.entries()
        }
        s.blocklists = lists
        return s
    }

    public func copyDatabase(to url: URL) throws {
        let fm = FileManager.default
        let folder = url.deletingLastPathComponent().appendingPathComponent(".copy-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: folder) }
        let copy = folder.appendingPathComponent(url.lastPathComponent)
        _ = try db.run("VACUUM INTO ?", [.text(copy.path)])
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: copy.path)
        try Self.flushToDisk(copy.path)
        guard rename(copy.path, url.path) == 0 else { throw Self.fileError(url) }
        try Self.flushToDisk(url.deletingLastPathComponent().path)
    }

    private static func flushToDisk(_ path: String) throws {
        let fd = open(path, O_RDONLY)
        guard fd >= 0 else { throw fileError(URL(fileURLWithPath: path)) }
        defer { close(fd) }
        guard fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0 else { throw fileError(URL(fileURLWithPath: path)) }
    }

    private static func fileError(_ url: URL) -> Error {
        CocoaError(.fileWriteUnknown, userInfo: [NSFilePathErrorKey: url.path, NSUnderlyingErrorKey: POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)])
    }

    static func removeUnfinishedCopies(beside database: URL) {
        let folder = database.deletingLastPathComponent()
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        for name in names where name.hasPrefix(".copy-") {
            try? FileManager.default.removeItem(at: folder.appendingPathComponent(name, isDirectory: true))
        }
    }

    public func backup() throws -> SettingsBackup {
        let snapshot = try loadConfiguration()
        var values: [String: String] = [:]
        for key in SettingsBackup.keys { values[key] = try setting(key) }
        return SettingsBackup(groups: snapshot.groups, rules: snapshot.rules, appGroups: snapshot.appGroups,
                              profiles: snapshot.profiles, blocklists: snapshot.blocklists,
                              settings: try loadAppSettings().forSharing, values: values)
    }

    public func restore(_ backup: SettingsBackup, takingEverything: Bool = false) throws {
        let current = try loadAppSettings()
        var settings = takingEverything ? current.takingEverything(from: backup.settings) : backup.settings.keepingLocal(from: current)
        settings.hasCompletedOnboarding = true
        let localHostsProfiles = takingEverything ? nil : (try setting(StoreKey.hostsProfiles))
            .flatMap { try? decoder.decode([HostsProfile].self, from: Data($0.utf8)) } ?? []
        let localFeeds = takingEverything ? nil : Dictionary(
            try db.query("SELECT json FROM blocklists", []) { try? decoder.decode(Blocklist.self, from: $0.data(0)) }
                .compactMap(\.self).filter { $0.feedAuth != nil }.map { ($0.id, $0.source) }, uniquingKeysWith: { first, _ in first })
        let localPolicies = takingEverything ? nil : (try setting(StoreKey.detectionPolicies))
            .flatMap { try? decoder.decode([String: DetectionPolicy].self, from: Data($0.utf8)) } ?? [:]
        try db.transaction {
            try db.execute("DELETE FROM rules")
            try db.execute("DELETE FROM rule_groups")
            try db.execute("DELETE FROM app_groups")
            try db.execute("DELETE FROM profiles")
            try db.execute("DELETE FROM blocklist_entries")
            try db.execute("DELETE FROM blocklists")
            for group in backup.groups {
                try db.run("INSERT INTO rule_groups (id, sort_order, json) VALUES (?, ?, ?)",
                           [.text(group.id.uuidString), .int(group.sortOrder), .blob(try encoder.encode(group))])
            }
            for var rule in backup.rules {
                rule.sectionScheduleID = nil
                try db.run("INSERT INTO rules (id, group_id, sort_order, enabled, json) VALUES (?, ?, ?, ?, ?)",
                           [.text(rule.id.uuidString), .text(rule.groupID.uuidString), .int(rule.sortOrder), .bool(rule.isEnabled),
                            .blob(try encoder.encode(rule))])
            }
            for group in backup.appGroups {
                try db.run("INSERT INTO app_groups (id, json) VALUES (?, ?)", [.text(group.id.uuidString), .blob(try encoder.encode(group))])
            }
            for profile in backup.profiles {
                try db.run("INSERT INTO profiles (id, sort_order, json) VALUES (?, ?, ?)",
                           [.text(profile.id.uuidString), .int(profile.sortOrder), .blob(try encoder.encode(profile))])
            }
            for list in backup.blocklists {
                var meta = list
                meta.entries = []
                if let localFeeds, localFeeds[list.id] != list.source { meta.feedAuth = nil }
                try db.run("INSERT INTO blocklists (id, sort_order, enabled, json) VALUES (?, ?, ?, ?)",
                           [.text(list.id.uuidString), .int(list.sortOrder), .bool(list.isEnabled), .blob(try encoder.encode(meta))])
                try db.reusing("INSERT OR IGNORE INTO blocklist_entries (list_id, value) VALUES (?, ?)") { insert in
                    for entry in list.entries { try insert.run([.text(list.id.uuidString), .text(entry.value)]) }
                }
            }
            for key in SettingsBackup.keys {
                try db.run("DELETE FROM settings WHERE key = ?", [.text(key)])
                try dropSetAside(key)
                if key == StoreKey.hostsProfiles, let local = localHostsProfiles {
                    let incoming = backup.values[key].flatMap { try? decoder.decode([HostsProfile].self, from: Data($0.utf8)) } ?? []
                    try setSetting(key, String(decoding: try encoder.encode(HostsProfile.keepingActive(incoming: incoming, local: local)), as: UTF8.self))
                    continue
                }
                if key == StoreKey.detectionPolicies, let local = localPolicies {
                    let incoming = backup.values[key].flatMap { try? decoder.decode([String: DetectionPolicy].self, from: Data($0.utf8)) } ?? [:]
                    try setSetting(key, String(decoding: try encoder.encode(DetectionPolicy.stricter(local: local, file: incoming)), as: UTF8.self))
                    continue
                }
                if let value = backup.values[key] { try setSetting(key, value) }
            }
            try saveAppSettings(settings)
            if takingEverything { try dropSetAside(StoreKey.appSettings) }
        }
    }

    public func loadApps() throws -> [AppIdentity] {
        try db.query("SELECT json FROM apps", []) { row -> AppIdentity? in
            do { return try decoder.decode(AppIdentity.self, from: row.data(0)) }
            catch {
                storeLog.error("Skipping undecodable program row: \(String(describing: error), privacy: .public)")
                return nil
            }
        }.compactMap(\.self)
    }

    public func saveApps(_ apps: [AppIdentity]) throws {
        try db.transaction {
            for a in apps {
                try db.run("INSERT INTO apps (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json",
                           [.text(a.id), .blob(try encoder.encode(a))])
            }
        }
    }


    public func save(rules: [Rule]) throws {
        try db.transaction {
            for r in rules {
                try db.run("INSERT INTO rules (id, group_id, sort_order, enabled, json) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET group_id = excluded.group_id, sort_order = excluded.sort_order, enabled = excluded.enabled, json = excluded.json",
                           [.text(r.id.uuidString), .text(r.groupID.uuidString), .int(r.sortOrder), .bool(r.isEnabled), .blob(try encoder.encode(r))])
            }
        }
    }

    public func save(rules: [Rule], deleting ids: [UUID], settings: [String: String]) throws {
        try db.transaction {
            for (key, value) in settings { try setSetting(key, value) }
            try save(rules: rules)
            try deleteRules(ids: ids)
        }
    }

    public func deleteRules(ids: [UUID]) throws {
        try db.transaction { for id in ids { try db.run("DELETE FROM rules WHERE id = ?", [.text(id.uuidString)]) } }
    }

    public func save(groups: [RuleGroup]) throws {
        try db.transaction {
            for g in groups {
                try db.run("INSERT INTO rule_groups (id, sort_order, json) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET sort_order = excluded.sort_order, json = excluded.json",
                           [.text(g.id.uuidString), .int(g.sortOrder), .blob(try encoder.encode(g))])
            }
        }
    }

    public func deleteGroup(id: UUID) throws {
        try db.transaction {
            try db.run("DELETE FROM rules WHERE group_id = ?", [.text(id.uuidString)])
            try db.run("DELETE FROM rule_groups WHERE id = ?", [.text(id.uuidString)])
        }
    }

    public func save(appGroups: [AppGroup]) throws {
        try db.transaction {
            for g in appGroups {
                try db.run("INSERT INTO app_groups (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json",
                           [.text(g.id.uuidString), .blob(try encoder.encode(g))])
            }
        }
    }

    public func deleteAppGroup(id: UUID) throws { try db.run("DELETE FROM app_groups WHERE id = ?", [.text(id.uuidString)]) }

    public func save(profiles: [Profile]) throws {
        try db.transaction {
            for p in profiles {
                try db.run("INSERT INTO profiles (id, sort_order, json) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET sort_order = excluded.sort_order, json = excluded.json",
                           [.text(p.id.uuidString), .int(p.sortOrder), .blob(try encoder.encode(p))])
            }
        }
    }

    public func deleteProfile(id: UUID) throws { try db.run("DELETE FROM profiles WHERE id = ?", [.text(id.uuidString)]) }

    public func save(blocklist list: Blocklist, replacingEntries: Bool = true) throws {
        var meta = list
        meta.entries = []
        let json = try encoder.encode(meta)
        try db.transaction {
            try db.run("INSERT INTO blocklists (id, sort_order, enabled, json) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET sort_order = excluded.sort_order, enabled = excluded.enabled, json = excluded.json",
                       [.text(list.id.uuidString), .int(list.sortOrder), .bool(list.isEnabled), .blob(json)])
            if replacingEntries {
                try db.run("DELETE FROM blocklist_entries WHERE list_id = ?", [.text(list.id.uuidString)])
                try db.reusing("INSERT OR IGNORE INTO blocklist_entries (list_id, value) VALUES (?, ?)") { insert in
                    for e in list.entries { try insert.run([.text(list.id.uuidString), .text(e.value)]) }
                }
            }
        }
    }

    public func deleteBlocklist(id: UUID) throws { try db.run("DELETE FROM blocklists WHERE id = ?", [.text(id.uuidString)]) }


    public func connectionCount() throws -> Int {
        Int(try db.query("SELECT COUNT(*) FROM connections", []) { $0.int(0) }.first ?? 0)
    }

    public func save(trafficRows rows: [TrafficLedger.Row]) throws {
        try db.transaction { try writeTraffic(rows) }
    }

    private func writeTraffic(_ rows: [TrafficLedger.Row]) throws {
        for r in rows {
            try db.run("INSERT INTO traffic_buckets (resolution, bucket_start, app_id, bytes_in, bytes_out, connections, denied) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(resolution, bucket_start, app_id) DO UPDATE SET bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, connections = excluded.connections, denied = excluded.denied",
                       [.int(r.resolution.rawValue), .int(r.bucketStart), .text(r.appID), .int(Int64(clamping: r.cell.bytesIn)),
                        .int(Int64(clamping: r.cell.bytesOut)), .int(r.cell.connections), .int(r.cell.denied)])
        }
    }

    public func save(flowRows rows: [FlowTraffic.Row]) throws {
        try db.transaction {
            for r in rows {
                try db.run("INSERT INTO flow_traffic (resolution, bucket_start, flow, bytes_in, bytes_out, opened) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(resolution, bucket_start, flow) DO UPDATE SET bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, opened = excluded.opened",
                           [.int(r.resolution.rawValue), .int(r.start), .int(Int64(bitPattern: r.flow)),
                            .int(Int64(clamping: r.received)), .int(Int64(clamping: r.sent)), .int(Int64(r.opened))])
            }
        }
    }

    public func flowRows() throws -> [FlowTraffic.Row] {
        try db.query("SELECT resolution, bucket_start, flow, bytes_in, bytes_out, opened FROM flow_traffic", []) { r in
            TrafficResolution(rawValue: Int(r.int(0))).map {
                FlowTraffic.Row(resolution: $0, start: Int(r.int(1)), flow: UInt64(bitPattern: r.int(2)),
                                received: UInt64(clamping: r.int(3)), sent: UInt64(clamping: r.int(4)), opened: UInt32(clamping: r.int(5)))
            }
        }.compactMap { $0 }
    }

    public func pruneFlowRows(before cutoffs: [TrafficResolution: Int]) throws {
        try db.transaction {
            for (res, start) in cutoffs {
                try db.run("DELETE FROM flow_traffic WHERE resolution = ? AND bucket_start < ?", [.int(res.rawValue), .int(start)])
            }
        }
    }

    public func clearHistory() throws {
        try db.transaction {
            try db.run("DELETE FROM connections")
            try db.run("DELETE FROM traffic_buckets")
            try db.run("DELETE FROM flow_traffic")
            try db.run("DELETE FROM connection_log")
            try db.run("DELETE FROM tls_posture")
        }
        logRemovals += 1
    }

    public func deleteHistory(of connections: [Connection]) throws {
        guard !connections.isEmpty else { return }
        let ids = String(decoding: try JSONEncoder().encode(connections.map(\.id)), as: UTF8.self)
        let flows = "[" + connections.map { String(Int64(bitPattern: FlowTraffic.key($0.id))) }.joined(separator: ",") + "]"
        var removed = 0
        defer { if removed > 0 { logRemovals += 1 } }
        try db.transaction {
            try db.run("DELETE FROM connections WHERE id IN (SELECT value FROM json_each(?))", [.text(ids)])
            try db.run("DELETE FROM flow_traffic WHERE flow IN (SELECT value FROM json_each(?))", [.text(flows)])
            for c in connections {
                removed += try db.run("DELETE FROM connection_log WHERE app_id = ?1 AND host = ?2 AND protocol = ?3 AND direction = ?4 AND (CASE WHEN ?4 = 'incoming' AND local_port > 0 THEN local_port ELSE port END) = ?5",
                                      [.text(c.app.id), .text(c.endpoint.displayHost), .text(c.endpoint.transport.rawValue),
                                       .text(c.direction.rawValue), .int(Int(c.servicePort))])
            }
        }
    }

    public func pruneHistory(now: Date, connectionRetentionDays: Int, ledgerCutoffs: [TrafficResolution: Int],
                             rolledUp rows: [TrafficLedger.Row] = []) throws {
        let cutoff = now.addingTimeInterval(-Double(max(1, connectionRetentionDays)) * 86_400)
        try db.transaction {
            try writeTraffic(rows)
            try db.run("DELETE FROM connections WHERE last_seen < ?", [.date(cutoff)])
            for (res, start) in ledgerCutoffs {
                try db.run("DELETE FROM traffic_buckets WHERE resolution = ? AND bucket_start < ?", [.int(res.rawValue), .int(start)])
            }
        }
        try pruneLog(before: cutoff)
    }


    public func append(log entries: [LogEntry]) throws {
        try db.transaction {
            try db.reusing("INSERT INTO connection_log (at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason, pid, local_port, rule_id, bundle_id, path, signature, user_id, started_by, route_kind, route_target, route_rule_id, started_chain) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)") { insert in
                for e in entries {
                    try insert.run([.date(e.at), .text(e.appID), .text(e.appName), .text(e.action.rawValue), .text(e.host), .text(e.ip),
                                    .int(Int(e.port)), .text(e.transport.rawValue), .text(e.direction.rawValue), .text(e.interface),
                                    .text(e.country), .text(e.reason), .int(Int(e.pid)), .int(Int(e.localPort)),
                                    .text(e.ruleID?.uuidString ?? ""), .text(e.bundleID), .text(e.path), .text(e.signature),
                                    .int(e.userID.map { Int($0) } ?? -1), .text(e.startedBy),
                                    .optionalText(e.route?.kind.rawValue), .optionalText(e.route?.target),
                                    .optionalText(e.route?.ruleID?.uuidString), .text(LogEntry.chainText(e.startedFrom))])
                }
            }
        }
    }

    private static func dropPrefixes(_ wanted: Bool) -> [SQLValue] {
        let prefixes = InspectionReport.dropReasonPrefixes
        precondition(prefixes.count == 4, "the log statement binds four drop reasons")
        return prefixes.map { .optionalText(wanted ? $0 : nil) }
    }

    public func logEntries(_ query: LogQuery, since: Date, until: Date = .distantFuture, limit: Int = 1000, offset: Int = 0) throws -> [LogEntry] {
        let needle = query.text.trimmingCharacters(in: .whitespaces)
        let pattern = needle.isEmpty ? nil : "%" + needle.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "%", with: "\\%").replacingOccurrences(of: "_", with: "\\_") + "%"
        return try db.query("SELECT seq, at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason, pid, local_port, rule_id, bundle_id, path, signature, user_id, started_by, route_kind, route_target, route_rule_id, started_chain FROM connection_log WHERE at >= ?1 AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR app_name LIKE ?3 ESCAPE '\\' OR host LIKE ?3 ESCAPE '\\' OR ip LIKE ?3 ESCAPE '\\' OR CAST(port AS TEXT) LIKE ?3 ESCAPE '\\' OR started_chain LIKE ?3 ESCAPE '\\') AND (?6 IS NULL OR instr(?6, char(31) || app_name || char(31)) > 0) AND (?7 IS NULL OR instr(?7, char(31) || host || char(31)) > 0) AND (?8 IS NULL OR instr(?8, char(31) || ip || char(31)) > 0) AND (?9 IS NULL OR instr(?9, char(31) || CAST(port AS TEXT) || char(31)) > 0) AND (?10 IS NULL OR instr(?10, char(31) || protocol || char(31)) > 0) AND (?11 IS NULL OR instr(?11, char(31) || direction || char(31)) > 0) AND (?12 IS NULL OR instr(?12, char(31) || country || char(31)) > 0) AND (?13 IS NULL OR instr(?13, char(31) || interface || char(31)) > 0) AND (?14 IS NULL OR instr(?14, char(31) || reason || char(31)) > 0) AND at <= ?15 AND (?16 = 0 OR route_kind IS NOT NULL) AND (?17 IS NULL OR instr(reason, ?17) = 1 OR instr(reason, ?18) = 1 OR instr(reason, ?19) = 1 OR instr(reason, ?20) = 1) ORDER BY at DESC, seq DESC LIMIT ?4 OFFSET ?5",
                            [.date(since), .optionalText(query.action?.rawValue), .optionalText(pattern), .int(limit), .int(offset),
                             .optionalText(query.bound(.application)), .optionalText(query.bound(.host)), .optionalText(query.bound(.address)),
                             .optionalText(query.bound(.port)), .optionalText(query.bound(.transport)), .optionalText(query.bound(.direction)),
                             .optionalText(query.bound(.country)), .optionalText(query.bound(.interface)), .optionalText(query.bound(.reason)), .date(until),
                             .bool(query.routed)] + Self.dropPrefixes(query.droppedByInspection)) { row in
            LogEntry(id: row.int(0), at: row.date(1), appID: row.text(2), appName: row.text(3),
                     action: RuleAction(rawValue: row.text(4)) ?? .deny, host: row.text(5), ip: row.text(6),
                     port: UInt16(clamping: row.int(7)), transport: TransportProtocol(rawValue: row.text(8)) ?? .tcp,
                     direction: TrafficDirection(rawValue: row.text(9)) ?? .outgoing, interface: row.text(10),
                     country: row.text(11), reason: row.text(12), pid: Int32(clamping: row.int(13)),
                     localPort: UInt16(clamping: row.int(14)), ruleID: UUID(uuidString: row.text(15)), bundleID: row.text(16),
                     path: row.text(17), signature: row.text(18), userID: row.int(19) < 0 ? nil : UInt32(clamping: row.int(19)),
                     startedBy: row.text(20),
                     route: RouteOutcome(storedKind: row.optionalText(21), target: row.optionalText(22), ruleID: row.optionalText(23)),
                     startedFrom: LogEntry.chain(row.text(24)))
        }
    }

    public func logEntries(after seq: Int64, limit: Int) throws -> [LogEntry] {
        try db.query("SELECT seq, at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason, pid, local_port, rule_id, bundle_id, path, signature, user_id, started_by, route_kind, route_target, route_rule_id, started_chain FROM connection_log WHERE seq > ? ORDER BY seq LIMIT ?",
                     [.int(Int(seq)), .int(limit)]) { row in
            LogEntry(id: row.int(0), at: row.date(1), appID: row.text(2), appName: row.text(3),
                     action: RuleAction(rawValue: row.text(4)) ?? .deny, host: row.text(5), ip: row.text(6),
                     port: UInt16(clamping: row.int(7)), transport: TransportProtocol(rawValue: row.text(8)) ?? .tcp,
                     direction: TrafficDirection(rawValue: row.text(9)) ?? .outgoing, interface: row.text(10),
                     country: row.text(11), reason: row.text(12), pid: Int32(clamping: row.int(13)),
                     localPort: UInt16(clamping: row.int(14)), ruleID: UUID(uuidString: row.text(15)), bundleID: row.text(16),
                     path: row.text(17), signature: row.text(18), userID: row.int(19) < 0 ? nil : UInt32(clamping: row.int(19)),
                     startedBy: row.text(20),
                     route: RouteOutcome(storedKind: row.optionalText(21), target: row.optionalText(22), ruleID: row.optionalText(23)),
                     startedFrom: LogEntry.chain(row.text(24)))
        }
    }

    public func setRoute(_ outcome: RouteOutcome, appID: String, host: String, transport: TransportProtocol,
                         direction: TrafficDirection, port: UInt16, since: Date = .distantPast, now: Date = Date()) throws {
        let earliest = max(since, now.addingTimeInterval(-Self.routeReportWindow))
        let changed = try db.query("UPDATE connection_log SET route_kind = ?1, route_target = ?2, route_rule_id = ?3, action = CASE WHEN ?1 = 'blocked' THEN 'deny' ELSE action END WHERE seq = (SELECT MAX(seq) FROM connection_log WHERE app_id = ?4 AND host = ?5 AND protocol = ?6 AND direction = ?7 AND port = ?8 AND route_kind IS NULL AND at >= ?9) RETURNING seq",
                                   [.text(outcome.kind.rawValue), .text(outcome.target), .optionalText(outcome.ruleID?.uuidString),
                                    .text(appID), .text(host), .text(transport.rawValue), .text(direction.rawValue), .int(Int(port)),
                                    .date(earliest)]) { $0.int(0) }
        for seq in changed {
            routeChanges += 1
            routeJournal.append((routeChanges, seq))
        }
        if routeJournal.count > Self.routeJournalLimit { routeJournal.removeFirst(routeJournal.count - Self.routeJournalLimit) }
    }

    static let routeReportWindow: TimeInterval = 120

    public func latestLogSeq() throws -> Int64 {
        try db.query("SELECT COALESCE(MAX(seq), 0) FROM connection_log") { $0.int(0) }.first ?? 0
    }

    public func refresh(_ index: LogIndex, last: Date?) throws {
        let (count, first, top) = try db.query("SELECT COUNT(*), COALESCE(MIN(seq), 0), COALESCE(MAX(seq), 0) FROM connection_log") {
            (Int($0.int(0)), $0.int(1), $0.int(2))
        }.first ?? (0, 0, 0)
        if index.removalsSeen != logRemovals || top < index.progress.newest { index.removeAll() }
        let held = index.count, (newest, seen) = index.progress
        let remembered = seen + 1 >= (routeJournal.first?.change ?? routeChanges + 1)
        let known = held == 0 ? 0
            : remembered ? newest
            : last.map { index.last(before: $0.addingTimeInterval(-Self.routeReportWindow * 2)) } ?? 0
        if held == 0 { index.reserve(count) }
        _ = try db.query("SELECT seq, at, user_id, pid, port, local_port, app_id, app_name, action, host, ip, protocol, direction, interface, country, reason, rule_id, bundle_id, path, signature, started_by, route_kind, route_target, route_rule_id, started_chain FROM connection_log WHERE seq > ? ORDER BY seq", [.int(known)]) { index.add($0) }
        let routed = held > 0 && remembered ? routeJournal.filter { $0.change > seen && $0.seq <= known }.map(\.seq) : []
        if !routed.isEmpty {
            let list = "[" + routed.map(String.init).joined(separator: ",") + "]"
            _ = try db.query("SELECT seq, at, user_id, pid, port, local_port, app_id, app_name, action, host, ip, protocol, direction, interface, country, reason, rule_id, bundle_id, path, signature, started_by, route_kind, route_target, route_rule_id, started_chain FROM connection_log WHERE seq IN (SELECT value FROM json_each(?)) ORDER BY seq", [.text(list)]) { index.add($0) }
        }
        index.noteRoutes(upTo: routeChanges)
        index.noteRemovals(upTo: logRemovals)
        if index.first < first { index.prune(before: first) }
        guard index.count != count else { return }
        index.removeAll()
        index.reserve(count)
        _ = try db.query("SELECT seq, at, user_id, pid, port, local_port, app_id, app_name, action, host, ip, protocol, direction, interface, country, reason, rule_id, bundle_id, path, signature, started_by, route_kind, route_target, route_rule_id, started_chain FROM connection_log WHERE seq > ? ORDER BY seq", [.int(Int64(0))]) { index.add($0) }
    }

    public func pruneLog(before cutoff: Date, keeping: Int = LogEntry.maximumKept) throws {
        try db.transaction {
            let outOfOrder = try db.query("SELECT EXISTS (SELECT 1 FROM connection_log WHERE at < ?1 AND seq > (SELECT MIN(seq) FROM connection_log WHERE at >= ?1))",
                                          [.date(cutoff)]) { $0.int(0) }.first ?? 0
            if outOfOrder != 0 { logRemovals += 1 }
            try db.run("DELETE FROM connection_log WHERE at < ?", [.date(cutoff)])
            try db.run("DELETE FROM connection_log WHERE seq <= (SELECT MAX(seq) FROM connection_log) - ?", [.int(keeping)])
        }
    }

    public func apply(_ update: RuleGroupWrite) throws {
        try db.transaction {
            if let id = update.deletedGroup { try deleteGroup(id: id) }
            for id in update.deletedLists { try deleteBlocklist(id: id) }
            try save(profiles: update.profiles)
            try save(groups: update.groups)
            try deleteRules(ids: update.removed)
            try save(rules: update.added)
            if let list = update.list { try save(blocklist: list, replacingEntries: true) }
            for (key, value) in update.settings { try setSetting(key, value) }
        }
    }


    public func replaceRules(groups: [RuleGroup], rules: [Rule], settings: [String: String] = [:]) throws {
        try db.transaction {
            try db.run("DELETE FROM rules")
            try db.run("DELETE FROM rule_groups")
            try save(groups: groups)
            try save(rules: rules)
            for (key, value) in settings { try setSetting(key, value) }
        }
    }
}
