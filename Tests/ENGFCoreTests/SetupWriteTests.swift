import Foundation
import Testing
@testable import ENGFCore

@Suite("Saving the setup") struct SetupWriteTests {
    private static func rows(_ url: URL, _ sql: StaticString = "SELECT id || CAST(json AS TEXT) FROM app_groups ORDER BY rowid") throws -> [String] {
        try SQLiteDatabase(path: url.path, isReadOnly: true).query(sql, []) { $0.text(0) }
    }

    private final class Written: @unchecked Sendable {
        private let lock = NSLock()
        private var all: [(part: SavedSetup.Part, different: Int)] = []

        func note(_ part: SavedSetup.Part, _ different: Int) { lock.withLock { all.append((part, different)) } }

        func callAsFunction(_ count: Int) throws -> (differences: [SavedSetup.Part: Int], last: Int) {
            let all = lock.withLock { all }
            try #require(all.count == count)
            let different = all.filter { $0.different > 0 }
            return (Dictionary(grouping: different, by: \.part).mapValues(\.count), different.last?.different ?? 0)
        }
    }

    private static func watched(_ store: Store) async -> Written {
        let written = Written()
        await store.watchWrites { written.note($0, $1) }
        return written
    }

    @Test func theLibraryWritesWhatSwiftWrote() async throws {
        let (dir, url) = try StoreFaultTests.fileStore(), (other, otherURL) = try StoreFaultTests.fileStore()
        defer { for dir in [dir, other] { try? FileManager.default.removeItem(at: dir) } }
        let library = try Store(location: .file(url)), swift = try Store(location: .file(otherURL)), random = RandomSetup(seed: 8)
        var all: [AppGroup] = []
        for round in 0..<150 {
            var new = try [random.item(AppGroup.self), random.item(AppGroup.self)]
            if let old = all.first { var changed = old; changed.name = "Name \(round) / \u{e9}\u{0}\u{1F600}"; new.append(changed) }
            all += new.prefix(2)
            try await library.save(appGroups: new)
            try await swift.saveAsSwift(appGroups: new)
            if round % 5 == 0 {
                let id = all.remove(at: all.count / 2).id
                try await library.deleteAppGroup(id: id)
                try await swift.deleteAsSwift(appGroup: id)
            }
        }
        let (ours, theirs) = (try Self.rows(url), try Self.rows(otherURL))
        #expect(ours.count == all.count && ours == theirs)
        #expect(try Self.rows(url, "SELECT DISTINCT typeof(id) || typeof(json) FROM app_groups") == ["textblob"])
    }

    @Test func theLibraryWritesRulesAsSwiftDid() async throws {
        let (dir, url) = try StoreFaultTests.fileStore(), (other, otherURL) = try StoreFaultTests.fileStore()
        defer { for dir in [dir, other] { try? FileManager.default.removeItem(at: dir) } }
        let library = try Store(location: .file(url)), swift = try Store(location: .file(otherURL)), random = RandomSetup(seed: 10)
        var groups: [RuleGroup] = [], rules: [Rule] = [], profiles: [Profile] = []
        for round in 0..<150 {
            groups.append(try random.item(RuleGroup.self))
            profiles.append(try random.item(Profile.self))
            var new = try (0..<4).map { _ in var rule = try random.item(Rule.self); rule.groupID = random.oneOf(groups).id; return rule }
            if var old = rules.first { (old.name, old.sortOrder, old.isEnabled) = ("Name \(round) / \u{e9}\u{0}\u{1F600}", -round, round % 2 == 0); new.append(old) }
            rules += new.prefix(4)
            try await library.save(groups: Array(groups.suffix(2)))
            try await swift.putAsSwift(groups: Array(groups.suffix(2)))
            try await library.save(profiles: Array(profiles.suffix(2)))
            try await swift.putAsSwift(profiles: Array(profiles.suffix(2)))
            try await library.save(rules: new)
            try await swift.putAsSwift(rules: new)
            guard round % 5 == 4 else { continue }
            let gone = rules[5..<8].map(\.id), group = groups.removeFirst().id, profile = profiles.removeFirst().id
            try await library.deleteRules(ids: gone)
            try await swift.removeAsSwift(.rules, gone)
            try await library.deleteGroup(id: group)
            try await swift.removeAsSwift(.ruleGroups, [group])
            try await library.deleteProfile(id: profile)
            try await swift.removeAsSwift(.profiles, [profile])
            rules.removeAll { gone.contains($0.id) || $0.groupID == group }
        }
        let columns: [(StaticString, Int)] = [
            ("SELECT id || group_id || sort_order || typeof(sort_order) || enabled || typeof(enabled) || typeof(json) || hex(json) FROM rules ORDER BY rowid", rules.count),
            ("SELECT id || sort_order || typeof(sort_order) || typeof(json) || hex(json) FROM rule_groups ORDER BY rowid", groups.count),
        ]
        for (sql, count) in columns {
            let ours = try Self.rows(url, sql)
            #expect(ours.count == count && count > 100)
            #expect(try ours == Self.rows(otherURL, sql))
        }
        let sql: StaticString = "SELECT id || sort_order || typeof(sort_order) || typeof(json) || CAST(json AS TEXT) FROM profiles ORDER BY rowid"
        let ours = try Self.rows(url, sql).map { Profile.ordered(Data($0.utf8)) }
        #expect(ours.count == profiles.count && ours.count > 100)
        #expect(try ours == Self.rows(otherURL, sql).map { Profile.ordered(Data($0.utf8)) })
    }

    @Test func settingsKeepWhatALaterVersionSaved() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), encoder = JSONEncoder()
        var settings = AppSettings(), hours = Schedule(name: "Hours")
        try await store.saveAppSettings(settings)
        try await store.setSetting(StoreKey.schedules, String(decoding: encoder.encode([hours]), as: UTF8.self))
        for key in [StoreKey.appSettings, StoreKey.schedules] {
            let text = try #require(await store.setting(key)), start = try #require(text.firstIndex(of: "{"))
            try await store.putAsSwift(setting: key, text.replacingCharacters(in: start...start, with: "{\"later\":[1.50],"))
        }
        settings.alertTimeout = 77
        hours.name = "Later hours"
        try await store.saveAppSettings(settings)
        try await store.setSetting(StoreKey.schedules, String(decoding: encoder.encode([hours]), as: UTF8.self))
        #expect(try await store.loadAppSettings() == settings)
        for key in [StoreKey.appSettings, StoreKey.schedules] { #expect(try await store.setting(key)?.contains("\"later\":[1.50]") == true, "\(key)") }
        #expect(try await JSONDecoder().decode([Schedule].self, from: Data(#require(store.setting(StoreKey.schedules)).utf8)) == [hours])
        #expect(try SetupComparison.read(path: url.path)?.isSame == true)
    }

    @Test func aNewSetOfRulesKeepsWhatALaterVersionSaved() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), group = RuleGroup(name: "Mine")
        let (stays, goes) = (Rule(action: .deny, condition: RuleCondition(), groupID: group.id), Rule(action: .allow, condition: RuleCondition(), groupID: group.id))
        try await store.save(groups: [group])
        try await store.save(rules: [stays, goes])
        for table in ["rules", "rule_groups"] {
            let other = try SQLiteDatabase(path: url.path)
            if table == "rules" { try other.execute("UPDATE rules SET json = CAST(replace(CAST(json AS TEXT), '\"name\"', '\"later\":1,\"name\"') AS BLOB)") } else {
                try other.execute("UPDATE rule_groups SET json = CAST(replace(CAST(json AS TEXT), '\"name\"', '\"later\":1,\"name\"') AS BLOB)")
            }
        }
        try await store.replaceRules(RuleSetWrite(groups: [group], rules: [stays], appGroups: []))
        let saved = try Self.rows(url, "SELECT CAST(json AS TEXT) FROM rules UNION ALL SELECT CAST(json AS TEXT) FROM rule_groups")
        #expect(saved.count == 2 && saved.allSatisfy { $0.contains("\"later\":1") })
        #expect(try await store.loadConfiguration().rules.map(\.id) == [stays.id])
    }

    @Test func takingEverythingLeavesNoOldSetting() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [Profile(name: "Home", isFallback: true)], blocklists: [], settings: AppSettings(), values: [:])
        try await store.putAsSwift(setting: StoreKey.appSettings, #"{"fileProtectionMode":"later","later":1}"#)
        try await store.restore(backup)
        #expect(try await store.setting(StoreKey.appSettings)?.contains(#""later":1"#) == true)
        try await store.restore(backup, takingEverything: true)
        #expect(try await store.setting(StoreKey.appSettings)?.contains("later") == false)
    }

    @Test func aRestoreWithOneIdTwiceChangesNothing() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), group = RuleGroup(name: "Mine"), profile = Profile(name: "Home", isFallback: true)
        try await store.save(groups: [group])
        let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [profile, profile], blocklists: [], settings: AppSettings(), values: [:])
        await #expect(throws: SQLiteError.self) { try await store.restore(backup) }
        let saved = try await store.loadConfiguration()
        #expect(saved.groups == [group] && saved.profiles.isEmpty)
    }

    @Test func rulesAreSavedWithoutTheCopy() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), group = RuleGroup(name: "Mine"), profile = Profile(name: "Home", isFallback: true)
        try Data().write(to: dir.appendingPathComponent("Backups"))
        let rule = Rule(action: .deny, condition: RuleCondition(), groupID: group.id)
        try await store.save(groups: [group])
        try await store.save(rules: [rule])
        try await store.save(profiles: [profile])
        #expect(await store.isCopyMissing)
        #expect(try Self.rows(url, "SELECT id FROM rules UNION ALL SELECT id FROM rule_groups UNION ALL SELECT id FROM profiles") == [rule.id, group.id, profile.id].map(\.uuidString))
        #expect(try Self.rows(url, "PRAGMA application_id") == ["0"])
        try FileManager.default.removeItem(at: dir.appendingPathComponent("Backups"))
        try await store.copySetupBeforeWriting()
        try await store.deleteRules(ids: [rule.id])
        #expect(try Self.rows(url, "PRAGMA application_id") != ["0"])
        #expect(try Self.rows(dir.appendingPathComponent("Backups/before-0.6.0.sqlite"), "SELECT id FROM rules") == [rule.id.uuidString])
        #expect(try Self.rows(url, "SELECT id FROM rules").isEmpty)
    }

    @Test func theLibraryWritesListsAsSwiftDid() async throws {
        let (dir, url) = try StoreFaultTests.fileStore(), (other, otherURL) = try StoreFaultTests.fileStore()
        defer { for dir in [dir, other] { try? FileManager.default.removeItem(at: dir) } }
        let library = try Store(location: .file(url)), swift = try Store(location: .file(otherURL)), random = RandomSetup(seed: 9)
        var all: [Blocklist] = []
        for round in 0..<200 {
            var list = try round % 3 == 0 || all.isEmpty ? random.item(Blocklist.self) : random.oneOf(all)
            if round % 3 == 1 { (list.name, list.sortOrder, list.isEnabled) = ("Name \(round) / \u{e9}\u{0}\u{1F600}", -round, round % 2 == 0) }
            list.entries = BlocklistEntries((0..<random.number(below: 40)).compactMap { _ in BlocklistEntry("host\(random.number(below: 20)).example") })
            let withEntries = round % 4 != 3
            try await library.save(blocklist: list, replacingEntries: withEntries)
            try await swift.saveAsSwift(blocklist: list, replacingEntries: withEntries)
            all.removeAll { $0.id == list.id }
            all.append(list)
            guard round % 7 == 6 else { continue }
            let id = all.removeFirst().id
            try await library.deleteBlocklist(id: id)
            try await swift.deleteAsSwift(blocklist: id)
        }
        let columns: StaticString = "SELECT id || typeof(id) || sort_order || typeof(sort_order) || enabled || typeof(enabled) || typeof(json) || hex(json) FROM blocklists ORDER BY rowid"
        let ours = try Self.rows(url, columns)
        #expect(ours.count == all.count && ours.count > 20)
        #expect(try ours == Self.rows(otherURL, columns))
        let entries: StaticString = "SELECT list_id || value || typeof(value) FROM blocklist_entries ORDER BY list_id, value"
        let saved = try Self.rows(url, entries)
        #expect(saved.count > 100)
        #expect(try saved == Self.rows(otherURL, entries))
    }

    @Test func theKeyOfAnEarlyBuildStaysUntilItIsMoved() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        var list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!), entries: [BlocklistEntry("a.example")!], feedAuth: FeedAuth(username: "u"))
        try await store.save(blocklist: list)
        #expect(try SavedSetup(path: url.path).feedKeys.isEmpty)
        try SQLiteDatabase(path: url.path).execute("UPDATE blocklists SET json = CAST(replace(CAST(json AS TEXT), '\"feedAuth\":{', '\"feedAuth\":{\"apiKey\":\"made up\",') AS BLOB)")
        list.blockedToday = 3
        try await store.save(blocklist: list, replacingEntries: false)
        try await store.save(blocklist: list)
        #expect(try await store.loadConfiguration().blocklists.first?.feedAuth == FeedAuth(username: "u", apiKey: "made up"))
        #expect(try SavedSetup(path: url.path).feedKeys == [list.id: "made up"])
        #expect(try SetupComparison.read(path: url.path)?.isSame == true)
        #expect(try await !String(decoding: store.backup().encoded(), as: UTF8.self).contains("made up"))
        try await store.save(blocklist: list, replacingEntries: false, droppingKey: true)
        #expect(try SavedSetup(path: url.path).feedKeys.isEmpty)
        let saved = try await store.loadConfiguration().blocklists
        #expect(saved.map(\.feedAuth) == [list.feedAuth] && saved.map(\.blockedToday) == [3] && saved.map(\.entries) == [list.entries])
    }

    @Test func aListNotReadBackIsFound() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), written = await Self.watched(store)
        let list = Blocklist(name: "First", source: .imported(path: "a.txt"), entries: ["a.example", "b.example"].compactMap { BlocklistEntry($0) }, updatedAt: Date(timeIntervalSinceReferenceDate: 0.1), feedAuth: FeedAuth(username: "u", apiKey: "k"))
        try await store.save(blocklist: list)
        #expect(try written(1).differences.isEmpty)
        try SQLiteDatabase(path: url.path).execute("CREATE TRIGGER lose BEFORE INSERT ON blocklist_entries WHEN NEW.value = 'b.example' BEGIN SELECT RAISE(IGNORE); END")
        try await store.save(blocklist: list)
        #expect(try written(2).differences == [.blocklists: 1])
        try await store.save(blocklist: list, replacingEntries: false)
        #expect(try written(3).differences == [.blocklists: 1])
        try await store.deleteBlocklist(id: list.id)
        #expect(try written(4).differences == [.blocklists: 1])
        try SQLiteDatabase(path: url.path).execute("DROP TRIGGER lose; CREATE TRIGGER stay BEFORE DELETE ON blocklists BEGIN SELECT RAISE(IGNORE); END")
        try await store.save(blocklist: list)
        try await store.deleteBlocklist(id: list.id)
        #expect(try written(6).differences == [.blocklists: 2])
    }

    @Test func whatALaterVersionSavedStays() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        var group = AppGroup(name: "Browsers")
        try await store.save(appGroups: [group])
        try SQLiteDatabase(path: url.path).execute("UPDATE app_groups SET json = CAST(replace(CAST(json AS TEXT), '{', '{\"later\":[1],') AS BLOB)")
        group.name = "Other"
        try await store.save(appGroups: [group])
        let rows = try Self.rows(url)
        #expect(rows.count == 1 && rows[0].contains(#""later":[1]"#) && rows[0].contains("Other"))
        #expect(try await store.loadConfiguration().appGroups == [group])
    }

    @Test func whatIsNotReadBackIsFound() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), written = await Self.watched(store)
        let group = AppGroup(name: "First")
        try await store.save(appGroups: [group])
        #expect(try written(1).differences.isEmpty)
        try SQLiteDatabase(path: url.path).execute(
            "CREATE TRIGGER change AFTER UPDATE ON app_groups WHEN NEW.json LIKE '%First%' BEGIN UPDATE app_groups SET json = CAST(replace(CAST(NEW.json AS TEXT), 'First', 'Wrong') AS BLOB) WHERE id = NEW.id; END")
        try await store.save(appGroups: [group, AppGroup(name: "Second")])
        let found = try written(2)
        #expect(found.differences == [.appGroups: 1] && found.last == 1)
        let (bytes, reading) = (try await store.unlike([group], plain: [true]), try await store.unlike([group], plain: [false]))
        #expect(bytes == 1 && reading == 1)
    }

    @Test func theSetupIsCopiedBeforeTheFirstWriteAndOnlyOnce() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), copy = dir.appendingPathComponent("Backups/before-0.6.0.sqlite")
        let (first, second) = (AppGroup(name: "First"), AppGroup(name: "Second")), profile = Profile(name: "Home", isFallback: true)
        try await store.putAsSwift(profiles: [profile])
        try await store.saveAsSwift(appGroups: [first])
        #expect(!FileManager.default.fileExists(atPath: copy.path))
        try await store.save(appGroups: [second])
        try await store.deleteAppGroup(id: first.id)
        let before = try await Store(location: .file(copy)).loadSnapshot()
        #expect(before.appGroups == [first] && before.profiles == [profile])
        try await Store(location: .file(url)).copySetupBeforeWriting()
        #expect(try await Store(location: .file(copy)).loadConfiguration().appGroups == [first])
        #expect(try await store.loadConfiguration().appGroups == [second])
    }

    @Test func withoutTheCopyNothingIsWritten() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), group = AppGroup(name: "First")
        try await store.saveAsSwift(appGroups: [group])
        try Data().write(to: dir.appendingPathComponent("Backups"))
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(appGroups: [AppGroup(name: "Second")]) }
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.deleteAppGroup(id: group.id) }
        #expect(try await store.loadConfiguration().appGroups == [group])
        try await store.save(profiles: [Profile(name: "Home", isFallback: true)])
        try FileManager.default.removeItem(at: dir.appendingPathComponent("Backups"))
        try await store.deleteAppGroup(id: group.id)
        #expect(try await store.loadConfiguration().appGroups == [])
    }

    @Test func theCopyHasNoKeysAndNothingThatWasOnlySeen() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), copy = dir.appendingPathComponent("Backups/before-0.6.0.sqlite")
        var settings = AppSettings()
        settings.threatIntelBackups = [ThreatIntelAccount(provider: .otx)]
        settings.threatIntelParkedKeys = ["virustotal": "none"]
        settings.replaceSecrets { _, _ in "hunter2" }
        #expect(settings.secrets.count == 8)
        settings.threatIntelBackups[0].baseURL = "https://intel.example?key=hunter2"
        settings.dnsAppResolvers = ["com.example.app=https://dns.example/hunter2"]
        var saved = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(settings)) as? [String: Any])
        let addresses = saved.keys.filter { $0.hasSuffix("URL") }
        for name in addresses { saved[name] = "https://user:hunter2@host.example/bot/hunter2?token=hunter2" }
        #expect(addresses.count >= 5)
        settings = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: saved))
        try await store.putAsSwift(setting: StoreKey.appSettings, String(decoding: store.encoder.encode(settings), as: UTF8.self))
        let address = try #require(URL(string: "https://user:hunter2@lists.example:8443/a/b.txt?key=hunter2#hunter2")), plain = "https://lists.example:8443/a/b.txt"
        try await store.saveAsSwift(blocklist: Blocklist(name: "Feed", source: .remote(url: address), entries: [BlocklistEntry("a.example")!]))
        let subscription = RuleGroupSubscription(groupID: UUID(), url: address, updatedAt: Date(timeIntervalSince1970: 1))
        try await store.saveAsSwift(appGroups: [AppGroup(name: "First")])
        let all = SettingKeyTests.decidesWhatIsLetThrough.union(SettingKeyTests.isKeptForThePerson).union(SettingKeyTests.comesBackByItself)
        for key in all.subtracting([StoreKey.appSettings]) {
            let value = SettingKeyTests.isNotInTheCopy.contains(key) ? "hunter2" : "kept"
            try await store.putAsSwift(setting: key, value)
            try await store.moveAsSwift(setting: key, .aside)
        }
        try await store.putAsSwift(setting: StoreKey.ruleSubscriptions, String(decoding: JSONEncoder().encode([subscription]), as: UTF8.self))
        #expect(try await store.cleanUp(due: StoreKey.mcpCleanup) == .done)
        try await store.save(appGroups: [AppGroup(name: "Second")])
        #expect(try await store.cleanUp(due: StoreKey.mcpCleanup) == .done)
        #expect(try Data(contentsOf: copy).range(of: Data("hunter2".utf8)) == nil)
        let keys = try Self.rows(copy, "SELECT key FROM settings")
        let expected = all.subtracting(SettingKeyTests.isNotInTheCopy)
        #expect(Set(keys) == expected.union(expected.subtracting([StoreKey.appSettings]).map(Store.unreadableKey)))
        var without = settings
        without.replaceSecrets { _, _ in "" }
        without.threatIntelParkedKeys = [:]
        without.threatIntelBackups[0].baseURL = ""
        without.dnsAppResolvers = []
        (without.aiEndpointURL, without.dnsUpstreamURL, without.exitLookupURL, without.threatIntelBaseURL, without.webhookURL) = ("", "", "", "", "")
        let copied = try Store(location: .file(copy))
        #expect(try await copied.loadAppSettings() == without)
        #expect(try await copied.loadConfiguration().blocklists.map(\.remoteURL?.absoluteString) == [plain])
        let subscriptions = try await JSONDecoder().decode([RuleGroupSubscription].self, from: Data((copied.setting(StoreKey.ruleSubscriptions) ?? "").utf8))
        #expect(subscriptions.map(\.url.absoluteString) == [plain])
        #expect(try await store.loadAppSettings() == settings)
    }

    @Test func aCleanUpNeverMakesASaveDependOnANewCopy() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), backups = dir.appendingPathComponent("Backups")
        try await store.setSetting(StoreKey.mcpCleanup, "[]")
        try await store.save(appGroups: [AppGroup(name: "First")])
        try FileManager.default.removeItem(at: backups)
        try Data().write(to: backups)
        #expect(try await store.cleanUp(due: StoreKey.mcpCleanup) == .done)
        try await store.save(appGroups: [AppGroup(name: "Second")])
        #expect(try await store.loadConfiguration().appGroups.count == 2)
    }

    @Test func aGroupThatIsStillThereAfterItsRemovalIsFound() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url)), written = await Self.watched(store)
        let (first, second) = (AppGroup(name: "First"), AppGroup(name: "Second"))
        try await store.saveAsSwift(appGroups: [first, second])
        try await store.deleteAppGroup(id: first.id)
        #expect(try written(1).differences.isEmpty)
        try SQLiteDatabase(path: url.path).execute("CREATE TRIGGER stay BEFORE DELETE ON app_groups BEGIN SELECT RAISE(IGNORE); END")
        try await store.deleteAppGroup(id: second.id)
        #expect(try written(2).differences == [.appGroups: 1])
    }
}
