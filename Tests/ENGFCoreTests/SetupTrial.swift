import Foundation
import Testing
@testable import ENGFCore

final class SetupTrial {
    enum Kind: String, CaseIterable {
        case ruleAdded, ruleChanged, ruleRemoved, ruleMoved, ruleSwitched, rulesMerged, groupSaved, groupRemoved, profileSaved, profileRemoved
        case listImported, listEntriesReplaced, listSwitched, listRemoved, hostGroups, portGroups, schedules, appGroupSaved, appGroupRemoved
        case settingsSaved, restored, restoredWhole, synced, groupUpdated, expired
    }

    enum Writer: String { case library, swift, both }

    private let random: RandomSetup
    private let writer: Writer
    private var unlike = 0
    private var groups: [RuleGroup], rules: [Rule], appGroups: [AppGroup], profiles: [Profile], lists: [Blocklist]
    private var settings: AppSettings
    private var texts: [String: String] = [:]
    private static let listKeys = [StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules]
    private var clock: TimeInterval = 0
    private var now: Date { Date().addingTimeInterval(clock) }

    init(on store: Store, random: RandomSetup, writer: Writer = .library) async throws {
        (self.random, self.writer) = (random, writer)
        let saved = try await store.loadConfiguration()
        let database = try SQLiteDatabase(path: #require(store.url).path, isReadOnly: true)
        func asSaved<T: Identifiable>(_ items: [T], _ sql: StaticString) throws -> [T] where T.ID == UUID {
            let places = Dictionary(uniqueKeysWithValues: try database.query(sql, []) { $0.text(0) }.enumerated().map { ($1, $0) })
            return items.sorted { places[$0.id.uuidString, default: 0] < places[$1.id.uuidString, default: 0] }
        }
        groups = try asSaved(saved.groups, "SELECT id FROM rule_groups ORDER BY rowid")
        rules = try asSaved(saved.rules, "SELECT id FROM rules ORDER BY rowid")
        appGroups = saved.appGroups
        profiles = try asSaved(saved.profiles, "SELECT id FROM profiles ORDER BY rowid")
        lists = try asSaved(saved.blocklists, "SELECT id FROM blocklists ORDER BY rowid")
        settings = try await store.loadAppSettings()
        for key in Self.listKeys { texts[key] = try await store.setting(key) }
    }


    static func report(on copy: String, seed: UInt64, rounds: Int = 21, kinds: [Kind] = Kind.allCases, writer: Writer = .library) async -> (isSame: Bool, lines: [String]) {
        if let problem = SavedSetupCopyTests.problem(with: copy) { return (false, [problem]) }
        let folder = URL(fileURLWithPath: copy).deletingLastPathComponent().appendingPathComponent("trial-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        var step = "opening"
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let file = folder.appendingPathComponent("engf.sqlite")
            try FileManager.default.copyItem(atPath: copy, toPath: file.path)
            var store = try Store(location: .file(file))
            let trial = try await SetupTrial(on: store, random: RandomSetup(seed: seed), writer: writer)
            var found = try await trial.differences(in: store).map { "at the start: \($0)" }
            let (each, kinds) = (kinds.count, (0..<rounds).flatMap { _ in trial.shuffled(kinds) })
            let openings = 21, every = max(1, kinds.count / openings)
            var opened = 0
            for (number, kind) in kinds.enumerated() {
                if number % every == 0, opened < openings {
                    step = "opening \(opened)"
                    opened += 1
                    trial.clock = [0, 7_200, -7_200, 86_400, -86_400, 315_360_000, -788_400_000][opened % 7]
                    store = try Store(location: .file(file))
                    found += try await trial.differences(in: store).map { "opening \(opened): \($0)" }
                }
                step = "save \(number), \(kind)"
                try await trial.save(kind, in: store)
                found += try await trial.differences(in: store).map { "\(kind): \($0)" }
                if found.count > 20 { return (false, ["stopped after \(number + 1) saves"] + found) }
            }
            let sizes = "\(trial.rules.count) rules, \(trial.groups.count) groups, \(trial.lists.count) lists at the end"
            let summary = "\(kinds.count) saves of \(each) kinds, \(opened) openings: "
            return (found.isEmpty, [summary + (found.isEmpty ? "all as they should be" : "\(found.count) differences")] + found + [sizes])
        } catch let error as SQLiteError {
            return (false, ["SQLite error \(error.code) at \(step)"])
        } catch {
            return (false, ["\(type(of: error)) at \(step)"])
        }
    }


    func differences(in store: Store) async throws -> [String] {
        guard let path = store.url?.path, let both = try SetupComparison.read(path: path, now: now) else { return ["not compared"] }
        defer { unlike = 0 }
        var found = both.isSame ? [] : ["read twice, \(both.summary)"] + both.places
        if unlike > 0 { found.append("\(unlike) rows not as Swift writes them") }
        let setup = try SavedSetup(path: path, now: now), encoder = SavedForm.Dates.since1970.encoder
        func compare(_ part: SavedSetup.Part, _ expected: Data) {
            guard let differences = setup.differences(part, from: expected) else { found.append("\(part) not compared"); return }
            if differences.count > 0 { found.append("\(part) not as saved: \(differences.count) at \(differences.places.map(String.init).joined(separator: ", "))") }
        }
        func sorted<T>(_ items: [T], _ key: (T) -> (String, Int)) -> [T] {
            items.enumerated().map { (key($1), $0, $1) }.sorted { ($0.0.0, $0.0.1, $0.1) < ($1.0.0, $1.0.1, $1.1) }.map(\.2)
        }
        compare(.ruleGroups, try encoder.encode(sorted(groups) { ("", $0.sortOrder) }))
        compare(.rules, try encoder.encode(sorted(rules) { ($0.groupID.uuidString, $0.sortOrder) }))
        compare(.appGroups, try encoder.encode(appGroups))
        compare(.profiles, try encoder.encode(sorted(profiles) { ("", $0.sortOrder) }))
        let lists = sorted(lists) { ("", $0.sortOrder) }
        compare(.blocklists, try encoder.encode(lists.map { var list = $0; list.entries = []; return list }))
        compare(.settings, try encoder.encode(settings))
        func compareText<T: Codable>(_ part: SavedSetup.Part, _ key: String, _ type: T.Type) throws {
            compare(part, try JSONEncoder().encode(JSONDecoder().decode([T].self, from: Data((texts[key] ?? "[]").utf8))))
        }
        try compareText(.hostGroups, StoreKey.hostGroups, HostGroup.self)
        try compareText(.portGroups, StoreKey.portGroups, PortGroup.self)
        try compareText(.schedules, StoreKey.schedules, Schedule.self)
        for (place, list) in lists.enumerated() where !setup.hasEntries(list.entries, list: place) { found.append("entries not as saved at \(place)") }
        return found
    }


    private func shuffled<T>(_ items: [T]) -> [T] {
        var items = items
        for place in items.indices.reversed() { items.swapAt(place, random.number(below: place + 1)) }
        return items
    }

    private func some<T>(_ items: [T], _ most: Int = 4) -> [T] { Array(shuffled(items).prefix(1 + random.number(below: most))) }

    private func put<T: Identifiable>(_ items: [T], in all: inout [T]) {
        for item in items { if let place = all.firstIndex(where: { $0.id == item.id }) { all[place] = item } else { all.append(item) } }
    }

    private func newRules(_ count: Int = 3) throws -> [Rule] {
        try (0..<1 + random.number(below: count)).map { _ in
            var rule = try random.item(Rule.self)
            (rule.groupID, rule.createdAt) = (groups.isEmpty ? UUID() : random.oneOf(groups).id, now)
            return rule
        }
    }

    private func entries() -> BlocklistEntries {
        BlocklistEntries((0..<random.number(below: 300)).map { "host\(random.number(below: 1_000))-\($0).example" }.sorted().compactMap { BlocklistEntry($0) })
    }

    private func mixed<T: Codable>(_ item: T, with other: T, keeping: Set<String> = ["id"]) throws -> T {
        let dates = SavedForm.Dates.since1970
        guard var members = try JSONSerialization.jsonObject(with: dates.encoder.encode(item)) as? [String: Any],
              let others = try JSONSerialization.jsonObject(with: dates.encoder.encode(other)) as? [String: Any] else { return item }
        for name in Set(members.keys).union(others.keys).sorted() where !keeping.contains(name) && random.number(below: 6) == 0 { members[name] = others[name] ?? members[name] }
        return try dates.decoder.decode(T.self, from: JSONSerialization.data(withJSONObject: members))
    }

    private func text<T: Codable & Equatable & SendableMetatype>(of key: String, _ type: T.Type) throws -> String {
        let decoder = JSONDecoder()
        var items = texts[key].flatMap { try? decoder.decode([T].self, from: Data($0.utf8)) } ?? []
        if !items.isEmpty, random.number(below: 3) == 0 { items.remove(at: random.number(below: items.count)) }
        if !items.isEmpty { let place = random.number(below: items.count); items[place] = try mixed(items[place], with: random.item(type), keeping: []) }
        items.append(try random.item(type))
        return String(decoding: try JSONEncoder().encode(items), as: UTF8.self)
    }

    private var isSwiftWriting: Bool { writer == .swift || writer == .both && random.number(below: 2) == 0 }

    private func save(_ kind: Kind, in store: Store) async throws {
        switch kind {
        case .ruleAdded: try await save(rules: newRules(), in: store)
        case .ruleChanged: try await save(rules: some(rules).map { try mixed($0, with: random.item(Rule.self), keeping: ["id", "groupID"]) }, in: store)
        case .ruleSwitched: try await save(rules: some(rules).map { var rule = $0; rule.isEnabled.toggle(); rule.modifiedAt = now; return rule }, in: store)
        case .ruleMoved:
            try await save(rules: some(rules, 9).map { var rule = $0; rule.sortOrder = random.number(below: 40) - 5; if !groups.isEmpty { rule.groupID = random.oneOf(groups).id }; return rule }, in: store)
        case .ruleRemoved, .expired:
            let gone = Set(some(rules, kind == .expired ? 1 : 3).map(\.id))
            if kind == .expired {
                try await save(rules: rules.filter { gone.contains($0.id) }.map { var rule = $0; rule.lifetime = .until(now.addingTimeInterval(-1)); return rule }, in: store)
                try await store.setSetting(StoreKey.endedRules, String(decoding: JSONEncoder().encode(rules.filter { gone.contains($0.id) }), as: UTF8.self))
            }
            if isSwiftWriting { try await store.removeAsSwift(.rules, Array(gone)) } else { try await store.deleteRules(ids: Array(gone)) }
            rules.removeAll { gone.contains($0.id) }
        case .rulesMerged:
            let (text, gone, new) = (try text(of: StoreKey.hostGroups, HostGroup.self), Set(some(rules, 6).map(\.id)), try newRules(1))
            try await store.save(rules: new, deleting: Array(gone), settings: [StoreKey.hostGroups: text])
            put(new, in: &rules)
            rules.removeAll { gone.contains($0.id) }
            texts[StoreKey.hostGroups] = text
        case .groupSaved: try await save(groups: [random.item(RuleGroup.self)] + some(groups, 2).map { try mixed($0, with: random.item(RuleGroup.self)) }, in: store)
        case .groupRemoved:
            let sizes = Dictionary(rules.map { ($0.groupID, 1) }, uniquingKeysWith: +)
            guard groups.count > 2, let id = groups.min(by: { sizes[$0.id, default: 0] < sizes[$1.id, default: 0] })?.id else { return }
            if isSwiftWriting { try await store.removeAsSwift(.ruleGroups, [id]) } else { try await store.deleteGroup(id: id) }
            groups.removeAll { $0.id == id }
            rules.removeAll { $0.groupID == id }
        case .profileSaved:
            let new = try [random.item(Profile.self)] + some(profiles, 2).map { try mixed($0, with: random.item(Profile.self)) }
            let plain = try await store.isPlain(new)
            if isSwiftWriting { try await store.putAsSwift(profiles: new) } else { try await store.save(profiles: new) }
            unlike += try await store.unlike(new, plain: plain)
            put(new, in: &profiles)
        case .profileRemoved:
            guard profiles.count > 1 else { return }
            let id = random.oneOf(profiles).id
            if isSwiftWriting { try await store.removeAsSwift(.profiles, [id]) } else { try await store.deleteProfile(id: id) }
            profiles.removeAll { $0.id == id }
        case .listImported:
            var list = try random.item(Blocklist.self)
            (list.updatedAt, list.entries) = (now, entries())
            try await save(list, in: store)
        case .listEntriesReplaced:
            guard var list = lists.isEmpty ? nil : random.oneOf(lists) else { return }
            (list.updatedAt, list.entries) = (now, entries())
            try await save(list, in: store)
        case .listSwitched:
            guard var list = lists.isEmpty ? nil : random.oneOf(lists) else { return }
            list.isEnabled.toggle()
            list.blockedToday = random.number(below: 1_000)
            try await save(list, replacingEntries: false, in: store)
        case .listRemoved:
            guard lists.count > 1, let id = lists.min(by: { $0.entries.count < $1.entries.count })?.id else { return }
            if isSwiftWriting { try await store.deleteAsSwift(blocklist: id) } else { try await store.deleteBlocklist(id: id) }
            lists.removeAll { $0.id == id }
        case .hostGroups: try await save(text: text(of: StoreKey.hostGroups, HostGroup.self), StoreKey.hostGroups, in: store)
        case .portGroups: try await save(text: text(of: StoreKey.portGroups, PortGroup.self), StoreKey.portGroups, in: store)
        case .schedules: try await save(text: text(of: StoreKey.schedules, Schedule.self), StoreKey.schedules, in: store)
        case .appGroupSaved:
            let new = try [random.item(AppGroup.self)] + some(appGroups, 2).map { try mixed($0, with: random.item(AppGroup.self)) }
            let plain = try await store.isPlain(new)
            if isSwiftWriting { try await store.saveAsSwift(appGroups: new) } else { try await store.save(appGroups: new) }
            unlike += try await store.unlike(new, plain: plain)
            put(new, in: &appGroups)
        case .appGroupRemoved:
            guard appGroups.count > 1 else { return }
            let id = random.oneOf(appGroups).id
            if isSwiftWriting { try await store.deleteAsSwift(appGroup: id) } else { try await store.deleteAppGroup(id: id) }
            appGroups.removeAll { $0.id == id }
        case .settingsSaved:
            settings = try mixed(settings, with: random.item(AppSettings.self), keeping: [])
            let text = String(decoding: try SavedForm.Dates.since1970.encoder.encode(settings), as: UTF8.self)
            if isSwiftWriting { try await store.putAsSwift(setting: StoreKey.appSettings, text) } else { try await store.saveAppSettings(settings) }
        case .restored, .restoredWhole: try await restore(takingEverything: kind == .restoredWhole, in: store)
        case .synced:
            let new = try newRules(6)
            let (allGroups, allRules) = (groups + [try random.item(RuleGroup.self)], shuffled(rules) + new)
            let text = try text(of: StoreKey.schedules, Schedule.self)
            try await store.replaceRules(RuleSetWrite(groups: allGroups, rules: allRules, appGroups: appGroups, profiles: profiles, settings: [StoreKey.schedules: text]))
            (groups, rules, texts[StoreKey.schedules]) = (allGroups, allRules, text)
        case .groupUpdated: try await update(in: store)
        }
    }

    private func save(rules new: [Rule], in store: Store) async throws {
        let plain = try await store.isPlain(new)
        if isSwiftWriting { try await store.putAsSwift(rules: new) } else { try await store.save(rules: new) }
        unlike += try await store.unlike(new, plain: plain)
        put(new, in: &rules)
    }

    private func save(groups new: [RuleGroup], in store: Store) async throws {
        let plain = try await store.isPlain(new)
        if isSwiftWriting { try await store.putAsSwift(groups: new) } else { try await store.save(groups: new) }
        unlike += try await store.unlike(new, plain: plain)
        put(new, in: &groups)
    }

    private func save(_ list: Blocklist, replacingEntries: Bool = true, in store: Store) async throws {
        let plain = try await store.isPlain([list])
        if isSwiftWriting { try await store.saveAsSwift(blocklist: list, replacingEntries: replacingEntries) } else { try await store.save(blocklist: list, replacingEntries: replacingEntries) }
        unlike += try await store.unlike([list], plain: plain)
        if replacingEntries { unlike += try await store.differingEntries(of: list) }
        put([list], in: &lists)
    }

    private func save(text: String, _ key: String, in store: Store) async throws {
        if isSwiftWriting { try await store.putAsSwift(setting: key, text) } else { try await store.setSetting(key, text) }
        if try await store.setting(key) != text { unlike += 1 }
        texts[key] = text
    }

    private func restore(takingEverything: Bool, in store: Store) async throws {
        let backup = try await SavedForm.Dates.since1970.decoder.decode(SettingsBackup.self, from: store.backup().encoded())
        try await save(rules: newRules(), in: store)
        try await store.setSetting(StoreKey.hostGroups, "[]")
        try await store.restore(backup, takingEverything: takingEverything)
        (groups, rules, appGroups, profiles, lists) = (backup.groups, backup.rules, backup.appGroups, backup.profiles, backup.blocklists)
        for place in rules.indices { rules[place].sectionScheduleID = nil }
        for place in lists.indices { lists[place].heldUpdateCount = nil }
        let current = settings
        settings = takingEverything ? current.takingEverything(from: backup.settings) : backup.settings.keepingLocal(from: current)
        settings.hasCompletedOnboarding = true
        for key in Self.listKeys { texts[key] = backup.values[key] }
    }

    private func update(in store: Store) async throws {
        guard !groups.isEmpty else { return }
        var write = RuleGroupWrite(), list = try random.item(Blocklist.self)
        list.entries = entries()
        let group = try mixed(random.oneOf(groups), with: random.item(RuleGroup.self))
        write.groups = [group]
        write.removed = some(rules.filter { $0.groupID == group.id }).map(\.id)
        write.added = try newRules().map { var rule = $0; rule.groupID = group.id; return rule }
        write.profiles = try some(profiles, 1).map { try mixed($0, with: random.item(Profile.self)) }
        write.list = list
        try await store.apply(write)
        put(write.groups, in: &groups)
        put(write.profiles, in: &profiles)
        rules.removeAll { write.removed.contains($0.id) }
        put(write.added, in: &rules)
        put([list], in: &lists)
    }
}

extension Store {
    func saveAsSwift(appGroups: [AppGroup]) throws {
        let db = try rawDatabase
        try db.transaction {
            for g in appGroups {
                try db.run("INSERT INTO app_groups (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json", [.text(g.id.uuidString), .blob(try encoder.encode(g))])
            }
        }
    }

    func saveAsSwift(blocklist list: Blocklist, replacingEntries: Bool = true) throws {
        let db = try rawDatabase
        let id = list.id.uuidString
        try db.transaction {
            try db.run("INSERT INTO blocklists (id, sort_order, enabled, json) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET sort_order = excluded.sort_order, enabled = excluded.enabled, json = excluded.json",
                       [.text(id), .int(list.sortOrder), .bool(list.isEnabled), .blob(try encoder.encode(list.asSaved))])
            guard replacingEntries else { return }
            try db.run("DELETE FROM blocklist_entries WHERE list_id = ?", [.text(id)])
            try db.reusing("INSERT OR IGNORE INTO blocklist_entries (list_id, value) VALUES (?, ?)") { insert in for e in list.entries { try insert.run([.text(id), .text(e.value)]) } }
        }
    }

    private func row<T: SavedAsRow>(_ item: T) throws -> Data? { try rawDatabase.query(T.row, [.text(item.id.uuidString)]) { $0.data(0) }.first }

    func isPlain<T: SavedAsRow>(_ items: [T]) throws -> [Bool] {
        try items.map { item in try row(item).map { try T.ordered($0) == T.ordered(encoder.encode(decoder.decode(T.self, from: $0))) } ?? true }
    }

    func unlike<T: SavedAsRow>(_ items: [T], plain: [Bool]) throws -> Int {
        try zip(items, plain).count { item, isPlain in
            let row = try row(item) ?? Data(), written = try encoder.encode(item.asSaved)
            return try isPlain && T.ordered(row) != T.ordered(written) || (try? decoder.decode(T.self, from: row))?.asSaved != decoder.decode(T.self, from: written)
        }
    }

    func deleteAsSwift(appGroup id: UUID) throws { try rawDatabase.run("DELETE FROM app_groups WHERE id = ?", [.text(id.uuidString)]) }
    func deleteAsSwift(blocklist id: UUID) throws { try rawDatabase.run("DELETE FROM blocklists WHERE id = ?", [.text(id.uuidString)]) }
}

protocol SavedAsRow: Codable, Equatable, Identifiable where ID == UUID {
    static var row: StaticString { get }
    var asSaved: Self { get }
    static func ordered(_ row: Data) -> Data
}

extension SavedAsRow {
    static func ordered(_ row: Data) -> Data { row }
}

extension Rule: SavedAsRow {
    static var row: StaticString { "SELECT json FROM rules WHERE id = ?" }
    var asSaved: Rule { self }
}

extension RuleGroup: SavedAsRow {
    static var row: StaticString { "SELECT json FROM rule_groups WHERE id = ?" }
    var asSaved: RuleGroup { self }
}

extension Profile: SavedAsRow {
    static var row: StaticString { "SELECT json FROM profiles WHERE id = ?" }
    var asSaved: Profile { self }
    static func ordered(_ row: Data) -> Data {
        ["enabledGroupIDs", "enabledBlocklistIDs"].reduce(row) { row, name in
            let text = String(decoding: row, as: UTF8.self)
            guard let start = text.range(of: "\"\(name)\":["), let end = text[start.upperBound...].firstIndex(of: "]") else { return row }
            let ids = text[start.upperBound..<end].split(separator: ",").sorted().joined(separator: ",")
            return Data((text[..<start.upperBound] + ids + text[end...]).utf8)
        }
    }
}

extension AppGroup: SavedAsRow {
    static var row: StaticString { "SELECT json FROM app_groups WHERE id = ?" }
    var asSaved: AppGroup { self }
}

extension Blocklist: SavedAsRow {
    static var row: StaticString { "SELECT json FROM blocklists WHERE id = ?" }
    var asSaved: Blocklist {
        var list = self
        list.entries = []
        list.feedAuth?.apiKey = ""
        return list
    }
}
