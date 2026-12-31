import Foundation
import SQLite3
import Testing
@testable import ENGFCore

@Suite struct PublishedStoreWriter {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_RECORD_STORE"] != nil)) func record() async throws {
        let folder = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["ENGF_RECORD_STORE"]), isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let database = folder.appendingPathComponent("made-up.sqlite")
        for end in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: database.path + end) }
        let store = try Store(location: .file(database)), setup = MadeUpSetup()

        let groups = try setup.items(RuleGroup.self)
        var rules = try setup.items(Rule.self) { RuleValidator.validate($0).isEmpty }
        for i in rules.indices { rules[i].groupID = groups[i % groups.count].id }
        let profiles = try setup.items(Profile.self)
        try await store.save(groups: groups)
        try await store.save(rules: rules)
        try await store.save(appGroups: try setup.items(AppGroup.self))
        try await store.save(profiles: profiles)
        for list in try setup.items(Blocklist.self) { try await store.save(blocklist: list) }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        func save(_ key: String, _ value: some Encodable) async throws { try await store.setSetting(key, String(decoding: try encoder.encode(value), as: UTF8.self)) }
        try await save(StoreKey.hostGroups, setup.items(HostGroup.self))
        try await save(StoreKey.portGroups, setup.items(PortGroup.self))
        try await save(StoreKey.schedules, setup.items(Schedule.self))
        try await store.setSetting(StoreKey.activeProfileID, profiles[0].id.uuidString)
        try await store.saveAppSettings(setup.whole(AppSettings.self))
        #expect(setup.refused.isEmpty, "The setup has no value for \(setup.refused.sorted())")
        for form in setup.leftOut.sorted() { print("left out: \(form)") }
        let refusedEarlier = Store.latestSchemaVersion < 10 ? setup.unseen.filter { $0.contains("anyVPN") || $0.contains("regex") } : []
        let unseen = setup.unseen.subtracting(refusedEarlier).subtracting(["Rule.scheduledAction pass"])
        #expect(unseen.isEmpty, "No item has \(unseen.sorted())")

        var backup = try await store.backup()
        backup.createdAt = Date(timeIntervalSince1970: 1_800_000_000)
        let archive = try backup.encoded()
        let values = try await StoredValues.of(store)
        #expect(try StoredValues.of(SettingsBackup.decode(archive)) == values.filter { !$0.hasPrefix("settings") })
        try archive.write(to: folder.appendingPathComponent("backup.json"))
        try Data((values.joined(separator: "\n") + "\n").utf8).write(to: folder.appendingPathComponent("values.txt"))
        try Data(SQLText.dump(database.path).utf8).write(to: folder.appendingPathComponent("store.sql"))
        for end in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: database.path + end) }
    }
}

enum StoredValues {
    static func of(_ store: Store) async throws -> [String] {
        let snapshot = try await store.loadSnapshot(), settings = try await store.loadAppSettings()
        var values: [String: String] = [:]
        for key in [StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules] { values[key] = try await store.setting(key) }
        return try setup(snapshot.groups, snapshot.rules, snapshot.appGroups, snapshot.profiles, snapshot.blocklists, values) + list("settings", [settings])
    }

    static func of(_ backup: SettingsBackup) throws -> [String] {
        try setup(backup.groups, backup.rules, backup.appGroups, backup.profiles, backup.blocklists, backup.values)
    }

    private static func setup(_ groups: [RuleGroup], _ rules: [Rule], _ appGroups: [AppGroup], _ profiles: [Profile], _ lists: [Blocklist],
                              _ values: [String: String]) throws -> [String] {
        func read<T: Decodable>(_ key: String, _ type: T.Type) throws -> [T] { try JSONDecoder().decode([T].self, from: Data((values[key] ?? "[]").utf8)) }
        return try list("group", groups) + list("rule", rules) + list("appGroup", appGroups) + list("profile", profiles) + list("blocklist", lists)
            + list("hostGroup", read(StoreKey.hostGroups, HostGroup.self)) + list("portGroup", read(StoreKey.portGroups, PortGroup.self))
            + list("schedule", read(StoreKey.schedules, Schedule.self))
    }

    private static func list(_ name: String, _ items: [Any]) -> [String] { items.enumerated().flatMap { lines("\(name)[\($0.offset)]", $0.element) } }

    private static func lines(_ path: String, _ value: Any) -> [String] {
        let mirror = Mirror(reflecting: value)
        switch value {
        case let date as Date: return ["\(path) = \(date.timeIntervalSinceReferenceDate)"]
        case let url as URL: return ["\(path) = \(url.absoluteString)"]
        case let text as String: return ["\(path) = \(text.debugDescription)"]
        case is any CustomStringConvertible where mirror.displayStyle == .struct || mirror.displayStyle == nil: return ["\(path) = \(value)"]
        default: break
        }
        switch mirror.displayStyle {
        case .optional: return mirror.children.first.map { lines(path, $0.value) } ?? ["\(path) = nil"]
        case .collection: return mirror.children.isEmpty ? ["\(path) = []"] : mirror.children.enumerated().flatMap { lines("\(path)[\($0.offset)]", $0.element.value) }
        case .set, .dictionary: return ["\(path) = \(mirror.children.map { lines("", $0.value).joined(separator: ",") }.sorted())"]
        case .enum where mirror.children.isEmpty: return ["\(path) = \(value)"]
        default:
            if let items = value as? any Sequence { return lines(path, list(of: items)) }
            return mirror.children.flatMap { lines("\(path).\($0.label ?? "")", $0.value) }
        }
    }

    private static func list(of items: some Sequence) -> [Any] { items.map { $0 as Any } }
}

enum SQLText {
    struct Failed: Error { let what: String }

    static func dump(_ path: String) throws -> String {
        try open(path) { db in
            var out = "PRAGMA user_version = \(try rows(db, "PRAGMA user_version")[0][0]);\n"
            let made = try rows(db, "SELECT sql || ';' FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type = 'trigger', type = 'index', rowid").map { unquoted($0[0]) }
            out += made.joined(separator: "\n") + "\n"
            for table in try rows(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY rowid").map({ unquoted($0[0]) }) {
                for row in try rows(db, "SELECT * FROM \"\(table)\"") { out += "INSERT INTO \"\(table)\" VALUES (\(row.joined(separator: ", ")));\n" }
            }
            return out
        }
    }

    static func load(_ text: String, into path: String) throws {
        try open(path) { db in guard sqlite3_exec(db, "BEGIN; \(text) COMMIT;", nil, nil, nil) == SQLITE_OK else { throw Failed(what: String(cString: sqlite3_errmsg(db))) } }
    }

    static func run(_ sql: String, in path: String) throws {
        try open(path) { db in guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw Failed(what: String(cString: sqlite3_errmsg(db))) } }
    }

    static func texts(_ path: String, _ sql: String) throws -> [String] { try open(path) { db in try rows(db, sql).map { unquoted($0[0]) } } }

    private static func open<T>(_ path: String, _ body: (OpaquePointer) throws -> T) throws -> T {
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        guard sqlite3_open(path, &db) == SQLITE_OK, let db else { throw Failed(what: path) }
        return try body(db)
    }

    private static func rows(_ db: OpaquePointer, _ sql: String) throws -> [[String]] {
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else { throw Failed(what: String(cString: sqlite3_errmsg(db))) }
        var out: [[String]] = []
        while sqlite3_step(statement) == SQLITE_ROW {
            out.append(try (0..<sqlite3_column_count(statement)).map { column in
                switch sqlite3_column_type(statement, column) {
                case SQLITE_NULL: return "NULL"
                case SQLITE_INTEGER: return "\(sqlite3_column_int64(statement, column))"
                case SQLITE_FLOAT: return "\(sqlite3_column_double(statement, column))"
                case let type:
                    let bytes = sqlite3_column_blob(statement, column).map { Data(bytes: $0, count: Int(sqlite3_column_bytes(statement, column))) } ?? Data()
                    guard let text = String(data: bytes, encoding: .utf8), !text.utf8.contains(0) else { throw Failed(what: "A value that is no text") }
                    let literal = "'\(text.replacingOccurrences(of: "'", with: "''"))'"
                    return type == SQLITE_BLOB ? "CAST(\(literal) AS BLOB)" : literal
                }
            })
        }
        return out
    }

    private static func unquoted(_ literal: String) -> String { String(literal.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'") }
}

final class MadeUpSetup {
    private var turns: [String: Int] = [:]
    fileprivate var parts: Set<String> = []
    fileprivate var isWhole = false
    private(set) var refused: Set<String> = []
    private(set) var unseen: Set<String> = []
    private(set) var leftOut: Set<String> = []

    static let forms: [String: [String]] = [
        "AppMatcher": [#"{"kind":"any"}"#, ##"{"kind":"app","app":{"name":"Example","letter":"E","tileHex":"#112233","bundleID":"com.example.app","teamID":"ABCDE12345","identifyBy":"signature"}}"##,
                       ##"{"kind":"app","app":{"name":"tool","letter":"t","tileHex":"#445566","path":"/usr/local/bin/tool","identifyBy":"path","pinnedHash":"00ff","signingIdentifier":"com.example.tool"}}"##,
                       ##"{"kind":"app","app":{"name":"tool","letter":"t","tileHex":"#445566","path":"/usr/local/bin/older-tool","identifyBy":"path","pinnedHash":"00ff"}}"##,
                       #"{"kind":"group","group":"11111111-1111-4111-8111-111111111111"}"#, #"{"kind":"tag","tag":"work apps"}"#, #"{"kind":"appleServices"}"#,
                       #"{"kind":"developer","developer":{"teamID":"ABCDE12345","name":"Example Ltd"}}"#],
        "ServerMatcher": [#"{"kind":"any"}"#, #"{"kind":"host","value":"a.example.com"}"#, #"{"kind":"domain","value":"example.com"}"#, #"{"kind":"cidr","value":"10.0.0.0/8"}"#,
                          #"{"kind":"cidr","value":"2001:db8::1"}"#, #"{"kind":"group","value":"22222222-2222-4222-8222-222222222222"}"#, #"{"kind":"network","value":"localNetwork"}"#,
                          #"{"kind":"network","value":"onLink"}"#, #"{"kind":"regex","value":"^a[0-9]+\\.example$"}"#],
        "PortMatcher": [#"{"any":{}}"#, #"{"single":{"_0":443}}"#, #"{"range":{"_0":8000,"_1":8080}}"#, #"{"group":{"_0":"33333333-3333-4333-8333-333333333333"}}"#],
        "InterfaceMatcher": [#"{"kind":"any"}"#, #"{"kind":"kind","value":"vpn"}"#, #"{"kind":"named","value":"en7"}"#, #"{"any":{}}"#, #"{"kind":{"_0":"vpn"}}"#, #"{"named":{"_0":"en7"}}"#],
        "GeoMatcher": [#"{"any":{}}"#, #"{"countries":{"_0":["CH","PL"]}}"#, #"{"except":{"_0":["DE"]}}"#],
        "ProcessOwner": [#"{"system":{}}"#, #"{"user":{"_0":501}}"#],
        "InterfaceActivity": [#"{"state":"active","kind":"vpn"}"#, #"{"state":"inactive","kind":"wifi"}"#],
        "RuleLifetime": [#"{"kind":"forever"}"#, #"{"kind":"untilQuit"}"#, #"{"kind":"untilRestart"}"#, #"{"kind":"untilLogout"}"#, #"{"kind":"until","date":821692800.25}"#,
                         #"{"forever":{}}"#, #"{"untilQuit":{}}"#, #"{"untilRestart":{}}"#, #"{"untilLogout":{}}"#, #"{"until":{"_0":821692800.25}}"#],
        "RouteTarget": [#"{"kind":"anyVPN"}"#, #"{"kind":"vpn","service":"made-up-service"}"#, #"{"kind":"interface","name":"en7"}"#, #"{"kind":"socks5","host":"proxy.example","port":1080}"#,
                        #"{"kind":"httpConnect","host":"proxy.example","port":3128}"#, #"{"kind":"profileNetwork","profile":"44444444-4444-4444-8444-444444444444"}"#,
                        #"{"kind":"endpoint","host":"192.0.2.9"}"#, #"{"kind":"endpoint","host":"other.example","port":8443}"#],
        "BlocklistSource": [#"{"builtIn":{"version":3}}"#, #"{"imported":{"path":"/Users/made-up/lists/a b.txt"}}"#, #"{"remote":{"url":"https://lists.example/ads.txt?a=1&b=%20"}}"#],
        "BlocklistStatus": [#""ready""#, #""updating""#, #""failed""#, #""upToDate""#, #""loading""#],
        "ServerScope": [#""domain""#], "Kind": [#""program""#, #""script""#, #""file""#, #""developerID""#], "Size": [#""large""#], "CaptureAccessDecision": [#""allow""#, #""deny""#],
        "CIDR": [#""10.0.0.0/8""#, #""192.0.2.1""#, #""2001:db8::/32""#],
    ]
    private static let entries = ["ads.example", "10.0.0.0/8", "192.0.2.1", "https://a.example/x?y=1", "*.track.example"]
    private static let texts = ["Example", "żółw 😀", "a/b \"q\" \\", "two\nlines", "e\u{301}", "it's"]
    private static let reals: [Double] = [0.25, 3600, 1e-5, 1e16, 86_400]

    func items<T: Decodable>(_ type: T.Type, accept: (T) -> Bool = { _ in true }) throws -> [T] {
        var found: [T] = [], seen: Set<String> = [], made: Set<String> = [], idle = 0
        while idle < 1000 {
            parts = []
            let item = try value(type, "")
            made.formUnion(parts)
            guard !parts.isSubset(of: seen) || found.isEmpty, accept(item) else { idle += 1; continue }
            (found, seen, idle) = (found + [item], seen.union(parts), 0)
        }
        unseen.formUnion(made.subtracting(seen))
        return found
    }

    func whole<T: Decodable>(_ type: T.Type) throws -> T {
        isWhole = true
        defer { isWhole = false }
        return try value(type, "")
    }

    fileprivate func turn(_ name: String) -> Int {
        defer { turns[name, default: 0] += 1 }
        return turns[name, default: 0]
    }

    private func mixed(_ name: String) -> UInt64 {
        var z = UInt64(turn(name) + 1) &* 0x9E37_79B9_7F4A_7C15
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        return z ^ (z >> 27)
    }

    fileprivate func isLeftOut(_ field: String) -> Bool {
        guard !isWhole else { return false }
        let out = mixed("out") % 3 == 0
        parts.insert("\(field) \(out)")
        return out
    }

    fileprivate func value<T: Decodable>(_ type: T.Type, _ field: String) throws -> T {
        if let optional = type as? any MadeUpOptional.Type, let value = try optional.made(self, field) as? T { return value }
        if let plain = plain(type, field) as? T { return plain }
        let name = "\(type)"
        let known = (Self.forms[name] ?? []).compactMap { form in (try? JSONDecoder().decode(T.self, from: Data(form.utf8))).map { (form, $0) } }.filter { Self.isKnown($0.0, $0.1) }
        leftOut.formUnion(Set(Self.forms[name] ?? []).subtracting(known.map(\.0)).map { "\(name) \($0)" })
        if !known.isEmpty {
            let (form, value) = known[Int(mixed("form") % UInt64(known.count))]
            parts.insert("\(field) \(form)")
            return value
        }
        if let cases = type as? any CaseIterable.Type, let value = one(of: cases, field) as? T { return value }
        if let pairs = type as? any MadeUpPairs.Type, let value = try pairs.made(self, field) as? T { return value }
        return try T(from: Asked(setup: self, name: name, type: String(reflecting: type)))
    }

    private static func isKnown(_ form: String, _ value: Any) -> Bool {
        func holds(_ written: Any?, _ said: Any) -> Bool {
            guard let said = said as? [String: Any] else { return (written as? NSObject) == (said as? NSObject) }
            guard let written = written as? [String: Any] else { return false }
            return said.allSatisfy { holds(written[$0.key], $0.value) }
        }
        guard let value = value as? any Encodable, let written = try? JSONEncoder().encode(value),
              let said = try? JSONSerialization.jsonObject(with: Data(form.utf8), options: .fragmentsAllowed) else { return false }
        return holds(try? JSONSerialization.jsonObject(with: written, options: .fragmentsAllowed), said)
    }

    fileprivate func refuse(_ what: String) -> DecodingError {
        refused.insert(what)
        return .dataCorrupted(.init(codingPath: [], debugDescription: what))
    }

    fileprivate func form(_ name: String) throws -> any Decoder {
        let forms = Self.forms[name] ?? [], form = forms[turn(name) % max(1, forms.count)]
        parts.insert(form)
        return try JSONDecoder().decode(Grabbed.self, from: Data(form.utf8)).decoder
    }

    private func one<C: CaseIterable>(of type: C.Type, _ field: String) -> Any {
        let all = Array(type.allCases), value = all[Int(mixed("case") % UInt64(all.count))]
        parts.insert("\(field) \(value)")
        return value
    }

    private func plain(_ type: Any.Type, _ field: String) -> Any? {
        switch type {
        case is Bool.Type:
            let value = isWhole ? turn("bool") % 2 == 0 : mixed("bool") % 2 == 0
            parts.insert("\(field) \(value)")
            return value
        case is String.Type: return field.lowercased().contains("url") ? "https://service.example/\(turn("url"))" : "\(Self.texts[turn("text") % Self.texts.count]) \(turn("name"))"
        case is Int.Type: return 1 + turn("whole") % 50
        case is UInt16.Type: return UInt16(1000 + turn("whole"))
        case is UInt32.Type: return UInt32(501 + turn("whole"))
        case is UInt64.Type: return UInt64(1_000_000 + turn("whole"))
        case is Double.Type: return Self.reals[turn("real") % Self.reals.count]
        case is Date.Type: return Date(timeIntervalSinceReferenceDate: 800_000_000 + Double(turn("date")) * 86_400.123_456)
        case is URL.Type: return URL(string: "https://service.example/\(turn("url"))")
        case is Data.Type: return Data([1, 2, UInt8(truncatingIfNeeded: turn("data"))])
        case is UUID.Type: return UUID(uuidString: String(format: "%08X-0000-4000-8000-%012X", UInt32(truncatingIfNeeded: mixed("id") >> 32), turn("last")))
        case is BlocklistEntry.Type: return BlocklistEntry(Self.entries[turn("entry") % Self.entries.count])
        default: return "\(type)" == "BlocklistEntries" ? grown(type) : nil
        }
    }

    private func grown(_ type: Any.Type) -> Any? {
        guard let type = type as? any Decodable.Type else { return nil }
        let entries = Self.entries.compactMap(BlocklistEntry.init)
        return (try? JSONEncoder().encode(entries)).flatMap { try? JSONDecoder().decode(type, from: $0) }
    }
}

private struct Grabbed: Decodable {
    let decoder: any Decoder
    init(from decoder: any Decoder) { self.decoder = decoder }
}

private protocol MadeUpOptional { static func made(_ setup: MadeUpSetup, _ field: String) throws -> Any }

extension Optional: MadeUpOptional where Wrapped: Decodable {
    fileprivate static func made(_ setup: MadeUpSetup, _ field: String) throws -> Any { Optional(try setup.value(Wrapped.self, field)) as Any }
}

private protocol MadeUpPairs { static func made(_ setup: MadeUpSetup, _ field: String) throws -> Any }

extension Dictionary: MadeUpPairs where Key: Decodable, Value: Decodable {
    fileprivate static func made(_ setup: MadeUpSetup, _ field: String) throws -> Any { [try setup.value(Key.self, field): try setup.value(Value.self, field)] }
}

private final class Asked: Decoder {
    let setup: MadeUpSetup, name: String, type: String
    var isOut: [String: Bool] = [:]
    var codingPath: [any CodingKey] { [] }
    var userInfo: [CodingUserInfoKey: Any] { [:] }

    init(setup: MadeUpSetup, name: String, type: String) { (self.setup, self.name, self.type) = (setup, name, type) }

    func container<Key: CodingKey>(keyedBy type: Key.Type) throws -> KeyedDecodingContainer<Key> { KeyedDecodingContainer(Fields<Key>(asked: self)) }
    func unkeyedContainer() throws -> any UnkeyedDecodingContainer { Items(asked: self) }
    func singleValueContainer() throws -> any SingleValueDecodingContainer { throw setup.refuse(type) }

    struct Fields<Key: CodingKey>: KeyedDecodingContainerProtocol {
        let asked: Asked
        var codingPath: [any CodingKey] { [] }
        var allKeys: [Key] { [] }

        private func path(_ key: Key) -> String { "\(asked.name).\(key.stringValue)" }
        private func isOut(_ key: Key) -> Bool {
            if let known = asked.isOut[key.stringValue] { return known }
            let out = asked.setup.isLeftOut(path(key))
            asked.isOut[key.stringValue] = out
            return out
        }
        func contains(_ key: Key) -> Bool { !isOut(key) }
        func decodeNil(forKey key: Key) throws -> Bool { isOut(key) }
        func decode<T: Decodable>(_ type: T.Type, forKey key: Key) throws -> T { try asked.setup.value(type, path(key)) }
        func superDecoder(forKey key: Key) throws -> any Decoder {
            guard key.stringValue == "source" else { throw asked.setup.refuse(path(key)) }
            return try asked.setup.form("BlocklistSource")
        }
        func superDecoder() throws -> any Decoder { throw asked.setup.refuse(asked.name) }
        func nestedUnkeyedContainer(forKey key: Key) throws -> any UnkeyedDecodingContainer { Items(asked: asked) }
        func nestedContainer<Nested: CodingKey>(keyedBy type: Nested.Type, forKey key: Key) throws -> KeyedDecodingContainer<Nested> { throw asked.setup.refuse(path(key)) }
    }

    struct Items: UnkeyedDecodingContainer {
        let asked: Asked
        var count: Int? { 2 }
        var currentIndex = 0
        var codingPath: [any CodingKey] { [] }
        var isAtEnd: Bool { currentIndex >= 2 }

        init(asked: Asked) { self.asked = asked }

        mutating func decodeNil() throws -> Bool { false }
        mutating func decode<T: Decodable>(_ type: T.Type) throws -> T { currentIndex += 1; return try asked.setup.value(type, asked.name) }
        mutating func superDecoder() throws -> any Decoder { throw asked.setup.refuse(asked.name) }
        mutating func nestedUnkeyedContainer() throws -> any UnkeyedDecodingContainer { throw asked.setup.refuse(asked.name) }
        mutating func nestedContainer<Nested: CodingKey>(keyedBy type: Nested.Type) throws -> KeyedDecodingContainer<Nested> { throw asked.setup.refuse(asked.name) }
    }
}
