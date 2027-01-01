import ENGFRust
import Foundation
import SQLite3
import Testing
@testable import ENGFCore

@Suite struct SavedSetupTests {
    private static func withStore(_ body: (Store, String) async throws -> Void) async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-setup-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("engf.sqlite")
        let store = try Store(location: .file(file))
        try await body(store, file.path)
    }

    private static func fill(_ store: Store, _ random: RandomSetup) async throws {
        try await store.save(groups: (0..<3).map { _ in try random.item(RuleGroup.self) })
        try await store.save(rules: (0..<12).map { _ in try random.item(Rule.self) })
        try await store.save(appGroups: (0..<3).map { _ in try random.item(AppGroup.self) })
        try await store.save(profiles: (0..<3).map { _ in try random.item(Profile.self) })
        for _ in 0..<3 { try await store.save(blocklist: random.item(Blocklist.self)) }
        try await store.saveAppSettings(random.item(AppSettings.self))
        func list<T: Codable & Equatable & SendableMetatype>(_ type: T.Type) throws -> String { String(decoding: try JSONEncoder().encode((0..<4).map { _ in try random.item(type) }), as: UTF8.self) }
        try await store.setSetting(StoreKey.hostGroups, list(HostGroup.self))
        try await store.setSetting(StoreKey.portGroups, list(PortGroup.self))
        try await store.setSetting(StoreKey.schedules, list(Schedule.self))
    }

    private static func compared(_ path: String) throws -> SetupComparison { try #require(try SetupComparison.read(path: path)) }

    @Test func bothSidesCallTheSameSQLite() {
        let source = WireReader.filled { engf_sqlite_source($0, $1) }
        #expect(!source.isEmpty && String(decoding: source, as: UTF8.self) == String(cString: sqlite3_sourceid()))
    }

    @Test(arguments: PublishedStoreTests.versions) func publishedStoresAreReadAsSwiftReadsThem(_ version: String) async throws {
        try await PublishedStoreTests.withStore(version) { store in
            let path = try #require(store.url).path
            let found = try Self.compared(path)
            #expect(found.isSame && found.refused.isEmpty, "\(found.summary)")
            for part in SavedSetup.Part.allCases { #expect(try SavedSetup(path: path).items(part).count > 2, "\(part)") }
        }
    }

    @Test(arguments: 0..<24) func randomSetupsAreReadAsSwiftReadsThem(_ seed: Int) async throws {
        try await Self.withStore { store, path in
            try await Self.fill(store, RandomSetup(seed: UInt64(seed)))
            let found = try Self.compared(path)
            #expect(found.isSame && found.refused.isEmpty, "\(found.summary)")
        }
    }

    @Test func entriesThatAreMissingOnOneSideAreADifference() async throws {
        try await Self.withStore { store, path in
            var list = Blocklist(name: "L", source: .builtIn(version: 1))
            try await store.save(blocklist: list)
            #expect(try SavedSetup(path: path).hasEntries([], list: 0))
            list.entries = BlocklistEntries([BlocklistEntry("a.example")!])
            try await store.save(blocklist: list)
            let setup = try SavedSetup(path: path)
            #expect(setup.hasEntries(list.entries, list: 0) && !setup.hasEntries([], list: 0))
        }
    }

    @Test func anEmptyStoreIsAllDefaults() async throws {
        try await Self.withStore { _, path in
            let (found, setup) = (try Self.compared(path), try SavedSetup(path: path))
            #expect(found.summary == "same" && setup.source(.settings) == .missing)
        }
    }

    @Test(arguments: 0..<24) func brokenRowsAreLeftOutAlike(_ seed: Int) async throws {
        try await Self.withStore { store, path in
            let random = RandomSetup(seed: UInt64(1_000 + seed))
            try await Self.fill(store, random)
            for table in ["rules", "rule_groups", "app_groups", "profiles", "blocklists"] {
                let change = ["substr(json, 1, length(json) / 2)", "CAST(replace(CAST(json AS TEXT), '\"name\"', '\"nome\"') AS BLOB)", "x''", "CAST('null' AS BLOB)",
                              "CAST(replace(CAST(json AS TEXT), '\"id\":\"', '\"id\":\"x') AS BLOB)"][random.number(below: 5)]
                try SQLText.run("UPDATE \(table) SET json = \(change) WHERE rowid % 3 = 1", in: path)
            }
            let found = try Self.compared(path)
            #expect(found.isSame, "\(found.summary)")
            #expect(!found.refused.isEmpty)
        }
    }

    @Test func oneBadItemCostsOnlyItself() async throws {
        try await Self.withStore { store, path in
            try await Self.fill(store, RandomSetup(seed: 7))
            let schedules = try #require(try await store.setting(StoreKey.schedules))
            try await store.setSetting(StoreKey.schedules, schedules.dropLast() + #",{"id":"x"}]"#)
            try await store.setSetting(StoreKey.appSettings, #"{"alertTimeout":"soon","showAlerts":false,"vpnKillSwitch":3,"launchRules":[7]}"#)
            let found = try Self.compared(path)
            #expect(found.isSame, "\(found.summary)")
            #expect(found.refused == [.schedules: 1, .settings: 3] && found.places == ["schedules not read at 4"])
            let setup = try SavedSetup(path: path)
            #expect(try JSONDecoder().decode([Schedule].self, from: setup.items(.schedules)).count == 4)
            let settings = try SavedForm.Dates.since1970.decoder.decode(AppSettings.self, from: setup.items(.settings))
            #expect(settings.vpnKillSwitch && !settings.showAlerts && settings.alertTimeout == 120)
            #expect(setup.damagedSettings.sorted() == ["alertTimeout", "launchRules", "vpnKillSwitch"])
            #expect(setup.holdsFilter && setup.holdsEndpoint)
        }
    }

    @Test func aCopyPutAsideIsTakenBackAlike() async throws {
        try await Self.withStore { store, path in
            let random = RandomSetup(seed: 9)
            try await Self.fill(store, random)
            for key in [StoreKey.appSettings, StoreKey.hostGroups, StoreKey.schedules] {
                try await store.setAside(key)
                try await store.setSetting(key, key == StoreKey.appSettings ? "{}" : "[]")
            }
            #expect(try Self.compared(path).summary == "same")
            #expect(try SavedSetup(path: path).source(.hostGroups) == .copy)
            try await store.setSetting(Store.unreadableKey(StoreKey.hostGroups), "[{")
            #expect(try Self.compared(path).summary == "same")
            #expect(try SavedSetup(path: path).source(.hostGroups) == .saved)
        }
    }

    @Test func whatDiffersIsCountedByKind() async throws {
        try await Self.withStore { store, path in
            let random = RandomSetup(seed: 11)
            try await Self.fill(store, random)
            let setup = try SavedSetup(path: path)
            var rules = try SavedForm.Dates.since1970.decoder.decode([Rule].self, from: setup.items(.rules))
            rules[2].isEnabled.toggle()
            rules.removeLast()
            let found = try #require(setup.differences(.rules, from: SavedForm.Dates.since1970.encoder.encode(rules)))
            #expect(found.count == 2 && found.places == [2, rules.count])
            #expect(setup.differences(.rules, from: Data("{".utf8)) == nil)
            #expect(!setup.hasEntries([], list: 99))
        }
    }

    @Test func aDatabaseWithoutALogIsNotCompared() async throws {
        try await Self.withStore { store, path in
            _ = store
            let other = path + ".copy"
            try await store.copyDatabase(to: URL(fileURLWithPath: other))
            #expect(try SetupComparison.read(path: other) == nil)
        }
        #expect(throws: SQLiteError.self) { try SavedSetup(path: "/nonexistent/engf.sqlite") }
        #expect(throws: SQLiteError.self) { try SetupComparison.read(path: "/nonexistent/engf.sqlite") }
    }

    @Test func aDatabaseThatChangesMeanwhileIsNotCompared() async throws {
        try await Self.withStore { store, path in
            try await Self.fill(store, RandomSetup(seed: 12))
            #expect(try SetupComparison.read(path: path, between: { try SQLText.run("DELETE FROM profiles", in: path) }) == nil)
            #expect(try SetupComparison.read(path: path, between: { try SQLText.run("DELETE FROM connections WHERE 0", in: path) })?.isSame == true)
        }
    }

    @Test func otherEntriesAreCountedAndPlaced() async throws {
        try await Self.withStore { store, path in
            for (place, name) in ["a", "b"].enumerated() {
                var list = Blocklist(name: name, source: .builtIn(version: 1), entries: BlocklistEntries([BlocklistEntry("\(name).example")!]))
                list.sortOrder = place
                try await store.save(blocklist: list)
            }
            let swift = try SwiftSetup(StoreDatabase(path: path, isReadOnly: true))
            try SQLText.run("UPDATE blocklist_entries SET value = 'c.example' WHERE value = 'b.example'", in: path)
            let found = try SetupComparison(swift, SavedSetup(path: path))
            #expect(!found.isSame && found.listsWithOtherEntries == 1 && found.kinds == ["entries"] && found.places == ["blocklists other entries at 1"], "\(found.summary)")
        }
    }

    @Test func whatTheLibraryDoesNotKnowIsADifference() async throws {
        try await Self.withStore { store, path in
            try await Self.fill(store, RandomSetup(seed: 13))
            let setup = try SavedSetup(path: path)
            for part in SavedSetup.Part.allCases {
                let ours = String(decoding: setup.items(part), as: UTF8.self)
                #expect(setup.differences(part, from: Data(ours.utf8)) == .init(count: 0, places: []), "\(part)")
                let place = try #require(ours.firstIndex(of: "{"))
                let other = ours[...place] + #""later":1,"# + ours[ours.index(after: place)...]
                #expect(setup.differences(part, from: Data(other.utf8))?.count == 1, "\(part)")
            }
        }
    }

    @Test func theSettingsThatHoldAreThoseTheExtensionsGet() async throws {
        try await Self.withStore { store, path in
            let names = Mirror(reflecting: AppSettings()).children.compactMap(\.label).filter { $0 != "inspectionCatalogRevision" }
            let samples = try (0..<40).map { try Self.members(RandomSetup(seed: UInt64($0)).item(AppSettings.self)) }
            let strict = Set(["allowIncomingFromLocalNetwork", "readServerNames", "blocklistsFollowAliases", "countsUnknownCountries", "helpersAnyProgram", "vpnKillSwitch", "inspectionEnabled",
                              "intrusionDetection", "intrusionPrevention", "inspectionBlocksMismatch", "inspectionBlocksWeakTls", "inspectionUsesImportedRules"])
            let flawed = Set(["checksKnownFlaws", "asksNewServersOfFlawed"])
            for name in names {
                let effects = try samples.compactMap { $0[name] }.map { value in
                    let settings = try SavedForm.Dates.since1970.decoder.decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: [name: value]))
                    return SettingsEffects(from: AppSettings(), to: settings)
                }
                try await store.putAsSwift(setting: StoreKey.appSettings, "{\"\(name)\":[[{}]]}")
                let setup = try SavedSetup(path: path)
                #expect(setup.damagedSettings == [name])
                #expect(setup.holdsFilter == (flawed.contains(name) || effects.contains(where: \.reconfiguresFilter) && !strict.contains(name)), "\(name)")
                #expect(setup.holdsEndpoint == effects.contains(where: \.changesCaptureAccess), "\(name)")
                let damaged = try await store.readAppSettings().damaged
                let isDNS = effects.contains(where: \.restartsResolver) && name != "dnsSinkholeBlocklists"
                if damaged.all.isEmpty { #expect(!setup.holdsFilter && !setup.holdsEndpoint && !isDNS, "\(name)"); continue }
                #expect(damaged.all == [name] && damaged.ofFilter.isEmpty != setup.holdsFilter && damaged.ofEndpoint.isEmpty != setup.holdsEndpoint, "\(name)")
                #expect(damaged.ofDNS.isEmpty != isDNS, "\(name)")
            }
        }
    }

    private static func members(_ settings: AppSettings) throws -> [String: Any] {
        try #require(try JSONSerialization.jsonObject(with: SavedForm.Dates.since1970.encoder.encode(settings)) as? [String: Any])
    }
}
