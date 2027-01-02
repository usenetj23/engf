import ENGFRust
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
    public static let heldBackProblems = "heldBackProblems"
    public static let acceptedSkippedRows = "acceptedSkippedRows"
    public static let unsavedSetup = "unsavedSetup"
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
    public static let programListeners = "programListeners"
    public static let programIndustrial = "programIndustrial"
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
    public static let mcpUnread = "mcpUnread"
    public static let mcpCleanup = "mcpCleanup"
    public static let keysCleanup = "keysCleanup"
    public static let launchItems = "launchItems"
    public static let logFilters = "logFilters"
}

public actor Store {
    public enum Location: Sendable {
        case memory
        case file(URL)
    }

    public static var latestSchemaVersion: Int { StoreDatabase.latestVersion }

    let db: StoreDatabase
    private var hasSetupCopy = false
    private(set) var isCopyMissing = false
    private(set) var writesWithoutCopy = false
    var refusedGroups: Set<UUID> = []
    var refusedLists: Set<UUID> = [], refusedRuleGroups: Set<UUID> = []
    var narrowedGroups: [AppGroup] = []
    var widenedGroups: [AppGroup] = []
    var waitingRules: [UUID: WaitingRule] = [:]
    var isSetRefused = false
    var hasUnsavedNote = false
    var isLossUntold = false
    struct WaitingRule {
        let group: UUID
        let blocks: Bool
    }
    private var rewritten: Set<String> = []
    private var onWritten: (@Sendable (SavedSetup.Part, Int) -> Void)?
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
            db = try StoreDatabase(path: ":memory:")
            url = nil
        case .file(let fileURL):
            OwnFiles.prepare(database: fileURL, isDataFolder: fileURL == Self.defaultURL())
            try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            db = try StoreDatabase(path: fileURL.path)
            url = fileURL
            StoreDatabase.removeUnfinishedCopies(beside: fileURL)
        }
        try db.prepare()
        if url != nil, !db.hasWriteAheadLog { storeLog.notice("The database has no write-ahead log here; writes are fully synchronous") }
    }

    @discardableResult
    func savingSetup<T>(_ body: () throws -> T) throws -> T {
        let isOutermost = db.depth == 0, before = (waitingRules, hasUnsavedNote)
        do { return try db.transaction(body) } catch {
            if isOutermost { (waitingRules, hasUnsavedNote) = before }
            throw error
        }
    }

    func watchWrites(_ body: @escaping @Sendable (SavedSetup.Part, Int) -> Void) { onWritten = body }

    func checkWritten<T: Codable & Equatable & Identifiable>(_ part: SavedSetup.Part, _ items: [T], _ sql: Statement, leavingOut: (inout T) -> Void = { _ in }, more: () throws -> Int = { 0 }) where T.ID == UUID {
        guard let onWritten else { return }
        let count = (try? differing(items, sql, leavingOut: leavingOut) + more()) ?? items.count
        onWritten(part, count)
    }

    private func checkGone(_ part: SavedSetup.Part, _ ids: [UUID], _ sql: Statement) {
        guard let onWritten else { return }
        let count = (try? ids.reduce(0) { try $0 + db.query(sql, [.text($1.uuidString)]) { $0.int(0) }.count }) ?? ids.count
        onWritten(part, count)
    }

    func differing<T: Codable & Equatable & Identifiable>(_ items: [T], _ sql: Statement, leavingOut: (inout T) -> Void = { _ in }) throws -> Int where T.ID == UUID {
        try items.count { item in
            guard var found = try db.query(sql, [.text(item.id.uuidString)], { try? decoder.decode(T.self, from: $0.data(0)) }).first ?? nil else { return true }
            leavingOut(&found)
            return try found != decoder.decode(T.self, from: encoder.encode(item))
        }
    }

    public static func defaultURL() -> URL { AccountHome.dataFolder.appendingPathComponent("engf.sqlite") }

    public var schemaVersion: Int { db.version }

    public func setting(_ key: String) throws -> String? {
        try db.query(.setting, [.text(key)]) { $0.text(0) }.first
    }

    public func setSetting(_ key: String, _ value: String) throws {
        rewritten.remove(key)
        let value = try withNamedObjects(value, for: key)
        try put(setting: key, value)
    }

    public func loadAppSettings() throws -> AppSettings { try readAppSettings().settings }

    public struct SettingsRead: Sendable {
        public var settings: AppSettings
        public var unreadable = false
        public var restored = false
        public var damaged = DamagedSettings()
    }

    public struct DamagedSettings: Sendable, Equatable {
        public var ofFilter: [String] = [], ofEndpoint: [String] = [], ofDNS: [String] = []
        public var others: [String] = []

        public init() {}

        public var all: [String] { ofFilter + ofEndpoint + ofDNS + others }

        var holdsBack: Bool { all.count > others.count }

        public mutating func remove(_ names: Set<String>) {
            ofFilter.removeAll(where: names.contains)
            ofEndpoint.removeAll(where: names.contains)
            ofDNS.removeAll(where: names.contains)
            others.removeAll(where: names.contains)
        }
    }

    private func mended(_ saved: String) -> SettingsRead? {
        var saved = saved
        var reader = WireReader(WireReader.filled(room: 65_536) { out, capacity in saved.withUTF8 { engf_settings_mended($0.baseAddress, $0.count, out, capacity) } })
        guard let filter = reader.list({ $0.text() }), let endpoint = reader.list({ $0.text() }), let dns = reader.list({ $0.text() }), let others = reader.list({ $0.text() }), let json = reader.text(),
              let settings = try? decoder.decode(AppSettings.self, from: Data(json.utf8)) else { return nil }
        var read = SettingsRead(settings: settings, unreadable: true)
        (read.damaged.ofFilter, read.damaged.ofEndpoint, read.damaged.ofDNS, read.damaged.others) = (filter, endpoint, dns, others)
        return read
    }

    public func acceptDamagedSettings() throws {
        try savingSetup { try move(setting: StoreKey.appSettings, .accept) }
    }

    public func readAppSettings() throws -> SettingsRead {
        let key = StoreKey.appSettings
        if let copy = try setting(Self.unreadableKey(key)), let settings = try? decoder.decode(AppSettings.self, from: Data(copy.utf8)) {
            try restoreSetAside(key)
            return SettingsRead(settings: settings, restored: true)
        }
        guard let s = try setting(key) else { return SettingsRead(settings: AppSettings()) }
        do {
            let settings = try decoder.decode(AppSettings.self, from: Data(s.utf8))
            if let read = mended(s), read.damaged.holdsBack { return read }
            return SettingsRead(settings: settings)
        } catch {
            storeLog.error("Saved settings could not be read: \(String(describing: error), privacy: .public)")
            try setAside(key)
            return mended(s) ?? SettingsRead(settings: AppSettings(), unreadable: true)
        }
    }

    public static func unreadableKey(_ key: String) -> String { key + ".unreadable" }

    public func setAside(_ key: String) throws {
        try move(setting: key, .aside)
    }

    public func restoreSetAside(_ key: String) throws {
        try savingSetup {
            try move(setting: key, .back)
        }
    }

    public func dropSetAside(_ key: String) throws {
        try move(setting: Self.unreadableKey(key), .delete)
    }

    public func saveAppSettings(_ settings: AppSettings) throws {
        try setSetting(StoreKey.appSettings, String(decoding: try encoder.encode(settings), as: UTF8.self))
    }

    @discardableResult
    public func compact() throws -> Bool {
        try db.rewrite()
        return try db.emptyLog()
    }

    public enum CleanUp: Sendable { case done, notDue, noRoom, unfinished }

    public func cleanUp(due key: String) throws -> CleanUp {
        guard let due = try setting(key), !due.isEmpty else { return .notDue }
        if !rewritten.contains(key) {
            guard Self.hasRoom(for: sizeOnDisk, free: freeSpace) else { return .noRoom }
            try db.rewrite()
            rewritten.insert(key)
        }
        return try db.emptyLog() ? .done : .unfinished
    }

    static func hasRoom(for size: Int, free: Int?) -> Bool { free.map { $0 > size * 2 + roomLeftOver } ?? true }
    private static let roomLeftOver = 64 * 1_048_576

    private var sizeOnDisk: Int {
        guard let url else { return 0 }
        return ["", "-wal"].reduce(0) { $0 + ((try? FileManager.default.attributesOfItem(atPath: url.path + $1)[.size] as? NSNumber)?.intValue ?? 0) }
    }

    private var freeSpace: Int? {
        guard let url else { return nil }
        return [url.deletingLastPathComponent(), FileManager.default.temporaryDirectory].compactMap {
            try? $0.resourceValues(forKeys: [.volumeAvailableCapacityKey]).volumeAvailableCapacity
        }.min()
    }

    public func setSettings(_ settings: [String: String]) throws {
        try savingSetup { for (key, value) in settings { try setSetting(key, value) } }
    }

    public func loadSnapshot(connectionsSince: Date = .distantPast) throws -> StoreSnapshot {
        var s = try loadConfiguration()
        s.connections = try loadConnections(since: connectionsSince, skipped: &s.skippedConnections)
        s.trafficRows = try trafficRows()
        return s
    }

    func loadConfiguration() throws -> StoreSnapshot {
        var setup = try Self.configuration(from: db, decoder) { kind, error in
            storeLog.error("Skipping undecodable \(kind, privacy: .public) row: \(String(describing: error), privacy: .public)")
        }
        setup.rules = withoutDoubles(setup.rules)
        return setup
    }

    static func configuration(from db: StoreDatabase, _ decoder: JSONDecoder, skipping: (String, any Error) -> Void) throws -> StoreSnapshot {
        var s = StoreSnapshot()
        func rows<T: Decodable>(_ sql: Statement, _ type: T.Type, _ kind: String, read: ((Data) throws -> T)? = nil) throws -> [T] {
            try db.query(sql, []) { row -> T? in
                do { return try read?(row.data(0)) ?? decoder.decode(T.self, from: row.data(0)) }
                catch {
                    skipping(kind, error)
                    return nil
                }
            }.compactMap { item in
                if item == nil { s.skippedRows += 1 }
                return item
            }
        }
        s.groups = try rows(.ruleGroups, RuleGroup.self, "rule group")
        s.rules = try rows(.rules, Rule.self, "rule") { try Rule.saved($0, by: decoder) }
        s.appGroups = try rows(.appGroups, AppGroup.self, "application group")
        s.profiles = try rows(.profiles, Profile.self, "profile")
        var lists = try rows(.blocklists, Blocklist.self, "blocklist")
        for i in lists.indices {
            let id = lists[i].id.uuidString
            var entries = BlocklistEntries.Builder()
            _ = try db.query(.entries, [.text(id)]) { row in BlocklistEntry(row.text(0)).map { entries.add($0) } }
            lists[i].entries = entries.entries()
        }
        s.blocklists = lists
        return s
    }

    private func withoutDoubles(_ rules: [Rule]) -> [Rule] {
        let kept = RuleTightening.withoutDoubles(rules)
        guard kept.count < rules.count else { return rules }
        let doubled = Set(Dictionary(grouping: rules, by: \.id).filter { $1.count > 1 }.keys)
        do {
            try savingSetup {
                let rows = try db.query(.rulePlaces, []) { ($0.int(0), try? decoder.decode(Rule.self, from: $0.data(1)).id) }
                for (row, id) in rows where id.map(doubled.contains) == true { try db.run(.deleteRuleAt, [.int(Int(row))]) }
                try save(rules: kept.filter { doubled.contains($0.id) })
            }
            storeLog.notice("Rules saved twice: \(rules.count - kept.count) removed")
        } catch { storeLog.error("Rules saved twice stay in the database: \(String(describing: error), privacy: .public)") }
        return kept
    }

    public func copyDatabase(to url: URL) throws {
        try db.copy(to: url)
        OwnFiles.close(url, to: OwnFiles.file)
    }

    private var setupCopy: URL? { url?.deletingLastPathComponent().appendingPathComponent("Backups/before-0.6.0.sqlite") }

    public func copySetupBeforeWriting() throws {
        guard !hasSetupCopy, let url, let setupCopy else { return }
        do { try db.copySetup(of: url, to: setupCopy) } catch {
            isCopyMissing = true
            throw SetupCopyMissing(reason: error)
        }
        (hasSetupCopy, isCopyMissing) = (true, false)
    }

    public func backup() throws -> SettingsBackup {
        let snapshot = try loadConfiguration()
        var values: [String: String] = [:]
        for key in SettingsBackup.keys { values[key] = try setting(key) }
        return SettingsBackup(groups: snapshot.groups, rules: snapshot.rules, appGroups: snapshot.appGroups,
                              profiles: snapshot.profiles, blocklists: snapshot.blocklists,
                              settings: try loadAppSettings().forSharing, values: values)
    }

    public func restore(_ backup: SettingsBackup, takingEverything: Bool = false, withoutCopy: Bool = false) throws {
        do { try copySetupBeforeWriting() } catch {
            guard withoutCopy else { throw error }
            writesWithoutCopy = true
        }
        defer { writesWithoutCopy = false }
        try write(backup, takingEverything: takingEverything)
        (hasSetupCopy, isCopyMissing) = (true, false)
        (refusedGroups, refusedLists, refusedRuleGroups, narrowedGroups, widenedGroups, waitingRules, isSetRefused) = ([], [], [], [], [], [:], false)
        noteUnsaved()
    }

    private func write(_ backup: SettingsBackup, takingEverything: Bool) throws {
        let current = try loadAppSettings()
        var settings = takingEverything ? current.takingEverything(from: backup.settings) : backup.settings.keepingLocal(from: current)
        settings.hasCompletedOnboarding = true
        let localHostsProfiles = takingEverything ? nil : (try setting(StoreKey.hostsProfiles))
            .flatMap { try? decoder.decode([HostsProfile].self, from: Data($0.utf8)) } ?? []
        let localFeeds = takingEverything ? nil : Dictionary(
            try db.query(.anyBlocklists, []) { try? decoder.decode(Blocklist.self, from: $0.data(0)) }
                .compactMap(\.self).filter { $0.feedAuth != nil }.map { ($0.id, $0.source) }, uniquingKeysWith: { first, _ in first })
        let localPolicies = takingEverything ? nil : (try setting(StoreKey.detectionPolicies))
            .flatMap { try? decoder.decode([String: DetectionPolicy].self, from: Data($0.utf8)) } ?? [:]
        try savingSetup {
            try db.deleteSetup()
            let rules = RuleTightening.withoutDoubles(backup.rules).map { rule in
                var rule = rule
                rule.sectionScheduleID = nil
                return rule
            }
            for ids in [backup.groups.map(\.id), rules.map(\.id), backup.appGroups.map(\.id), backup.profiles.map(\.id), backup.blocklists.map(\.id)] where Set(ids).count < ids.count {
                throw SQLiteError(code: 19, message: "two items with one id", sql: "restore")
            }
            try put(groups: backup.groups)
            try put(rules: rules)
            try db.save(.appGroups, encoder.encode(backup.appGroups))
            try put(profiles: backup.profiles)
            for list in backup.blocklists {
                var list = list
                list.heldUpdateCount = nil
                if let localFeeds, localFeeds[list.id] != list.source { list.feedAuth = nil }
                try write(list)
            }
            for key in SettingsBackup.keys {
                try move(setting: key, .delete)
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
            if takingEverything { try move(setting: StoreKey.appSettings, .delete) }
            try saveAppSettings(settings)
            if takingEverything { try dropSetAside(StoreKey.appSettings) }
        }
    }

    public func loadApps() throws -> [AppIdentity] {
        try db.query(.apps, []) { row -> AppIdentity? in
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
                try db.run(.saveApp,
                           [.text(a.id), .blob(try encoder.encode(a))])
            }
        }
    }


    public func save(rules: [Rule]) throws {
        let held = try heldBack(rules)
        try write(rules: rules, without: held)
        try tell(held, of: rules)
    }

    func write(rules: [Rule], without held: HeldRules?) throws {
        let stricter = try held.map(stricterRows) ?? []
        let written = rules.filter { held?.ids.contains($0.id) != true } + stricter
        try savingSetup { try put(rules: written) }
        checkWritten(.rules, written, .rule)
    }

    public func save(rules: [Rule], deleting ids: [UUID], settings: [String: String]) throws {
        let held = try heldBack(rules), kept = try stayWith(held, ids)
        try savingSetup {
            try write(rules: rules, without: held)
            try deleteRules(ids: ids.filter { !kept.contains($0) })
            if held?.blocks == true { try write(rules: savedRules(Set(ids)).filter(\.mayAllow).map(\.withoutAllowing), without: nil) }
            for (key, value) in settings { try setSetting(key, value) }
        }
        try tell(held, of: rules, removals: kept)
    }

    public func deleteRules(ids: [UUID]) throws {
        try savingSetup { try remove(.rules, ids) }
        checkGone(.rules, ids, .isRule)
        for id in ids { waitingRules[id] = nil }
        noteUnsaved()
    }

    public func save(groups: [RuleGroup]) throws {
        try savingSetup { try put(groups: groups) }
        checkWritten(.ruleGroups, groups, .ruleGroup)
    }

    public func deleteGroup(id: UUID) throws {
        try savingSetup { try remove(.ruleGroups, [id]) }
        checkGone(.ruleGroups, [id], .isRuleGroup)
        waitingRules = waitingRules.filter { $0.value.group != id }
        noteUnsaved()
    }

    public func save(appGroups: [AppGroup]) throws {
        let ids = appGroups.map(\.id)
        try savingGroups(ids, as: appGroups) { try savingSetup { try db.save(.appGroups, encoder.encode(appGroups)) } }
        checkWritten(.appGroups, appGroups, .appGroup)
    }

    public func save(appGroups items: [LiveSetup.Unwritten.Item], deleting gone: [UUID]) throws {
        let groups = items.compactMap { try? decoder.decode(AppGroup.self, from: Data($0.text.utf8)) }
        try savingGroups(items.map(\.id) + gone, as: groups) {
            try savingSetup {
                if !gone.isEmpty { try db.delete(.appGroups, gone) }
                if !items.isEmpty { try db.save(.appGroups, Data("[\(items.map(\.text).joined(separator: ","))]".utf8)) }
            }
        }
        if !items.isEmpty { checkWritten(.appGroups, groups, .appGroup) }
        if !gone.isEmpty { checkGone(.appGroups, gone, .isAppGroup) }
    }

    public func deleteAppGroup(id: UUID) throws {
        try savingGroups([id], as: []) { try savingSetup { try db.delete(.appGroups, [id]) } }
        checkGone(.appGroups, [id], .isAppGroup)
    }

    public func save(profiles: [Profile]) throws {
        let kept = try groupsKeptOn()
        let written = profiles.map { profile in
            var profile = profile
            profile.enabledGroupIDs.formUnion(kept(profile.id))
            return profile
        }
        try savingSetup { try put(profiles: written) }
        checkWritten(.profiles, written, .profile)
    }

    public func deleteProfile(id: UUID) throws {
        try savingSetup { try remove(.profiles, [id]) }
        checkGone(.profiles, [id], .isProfile)
    }

    public func save(blocklist list: Blocklist, replacingEntries: Bool = true, droppingKey: Bool = false) throws {
        try copyBeforeSaving(list: list.id)
        try write(list, replacingEntries: replacingEntries, droppingKey: droppingKey)
        refusedLists.remove(list.id)
        noteUnsaved()
        check(list, replacingEntries: replacingEntries)
    }

    private func write(_ list: Blocklist, replacingEntries: Bool = true, droppingKey: Bool = false) throws {
        var meta = list
        meta.entries = []
        let json = try encoder.encode(meta)
        try savingSetup { try db.save(blocklist: json, entries: replacingEntries ? list.entries : nil, droppingKey: droppingKey) }
    }

    private func check(_ list: Blocklist, replacingEntries: Bool = true) {
        guard onWritten != nil else { return }
        var meta = list
        meta.entries = []
        meta.feedAuth?.apiKey = ""
        checkWritten(.blocklists, [meta], .blocklist, leavingOut: { $0.feedAuth?.apiKey = "" }, more: { replacingEntries ? try differingEntries(of: list) : 0 })
    }

    func differingEntries(of list: Blocklist) throws -> Int {
        let saved = try db.query(.anyEntries, [.text(list.id.uuidString)]) { $0.text(0) }
        return Set(saved.map { Data($0.utf8) }) == Set(list.entries.map { Data($0.value.utf8) }) ? 0 : 1
    }

    public func deleteBlocklist(id: UUID) throws {
        try copyBeforeSaving(list: id)
        try savingSetup { try db.deleteBlocklist(id: id) }
        refusedLists.remove(id)
        noteUnsaved()
        checkGone(list: id)
    }

    private func checkGone(list id: UUID) {
        checkGone(.blocklists, [id], .isBlocklist)
    }


    public func connectionCount() throws -> Int {
        Int(try db.query(.connectionCount, []) { $0.int(0) }.first ?? 0)
    }

    public func apply(_ update: RuleGroupWrite) throws {
        if update.list != nil || !update.deletedLists.isEmpty || update.settings[StoreKey.ruleSubscriptions] != nil { try copyBeforeSaving(update) }
        let held = try heldBack(update.added, with: update.groups)
        let kept = held?.blocks == true ? Set(try savedRules(Set(update.removed)).filter { $0.withoutAllowing.holdsBack }.map(\.id)) : []
        try savingSetup {
            if let id = update.deletedGroup { try deleteGroup(id: id) }
            for id in update.deletedLists { try db.deleteBlocklist(id: id) }
            try save(profiles: update.profiles)
            try save(groups: update.groups)
            try deleteRules(ids: update.removed.filter { !kept.contains($0) })
            try write(rules: savedRules(kept).filter(\.mayAllow).map(\.withoutAllowing), without: nil)
            try write(rules: update.added, without: held)
            if let list = update.list { try write(list) }
            for (key, value) in update.settings { try setSetting(key, value) }
        }
        refusedRuleGroups.subtract(update.groups.map(\.id) + [update.deletedGroup].compactMap(\.self))
        refusedLists.subtract(update.deletedLists + [update.list?.id].compactMap(\.self))
        for id in update.deletedLists where id != update.list?.id { checkGone(list: id) }
        if let list = update.list { check(list) }
        try tell(held, of: update.added, removals: kept)
    }
}
