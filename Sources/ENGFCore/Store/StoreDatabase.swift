import ENGFRust
import Foundation

private enum Code {
    static let noPermission: Int32 = 3, busy: Int32 = 5, locked: Int32 = 6, readOnly: Int32 = 8, readOrWrite: Int32 = 10, corrupt: Int32 = 11
    static let full: Int32 = 13, cannotOpen: Int32 = 14, mismatch: Int32 = 20, noDatabase: Int32 = 26
}

public struct SQLiteError: Error, CustomStringConvertible, LocalizedError, Sendable {
    public let code: Int32
    public let message: String
    public let sql: String
    public var description: String { "SQLite error \(code): \(message) [\(sql)]" }

    public var isPermanent: Bool {
        [Code.readOnly, Code.noPermission, Code.corrupt, Code.noDatabase].contains(code & 0xFF)
    }

    var isAboutTheDisk: Bool { [Code.full, Code.readOrWrite].contains(code & 0xFF) }

    public var errorDescription: String? {
        let number = String(code)
        return switch code & 0xFF {
        case Code.full: tr("The disk is full (SQLite error \(number)).")
        case Code.readOrWrite: tr("The disk could not be read or written (SQLite error \(number)).")
        case Code.readOnly, Code.noPermission: tr("eNGF's database cannot be written (SQLite error \(number)).")
        case Code.corrupt, Code.noDatabase: tr("eNGF's database is damaged (SQLite error \(number)).")
        case Code.busy, Code.locked: tr("eNGF's database is in use by another program (SQLite error \(number)).")
        case Code.cannotOpen: tr("eNGF's database could not be opened (SQLite error \(number)).")
        default: tr("eNGF's database reported an error: \(message) (SQLite error \(number)).")
        }
    }
}

enum Statement: UInt8, CaseIterable {
    case sortInMemory, changesByOthers, journal, setting, saveConnection, unfilledConnections, fillConnection, unfilledCount, connections, connection
    case saveEvidence, evidence, evidenceFindings, evidenceSizes, deleteEvidence, deleteAllEvidence, appGroupIds, ruleGroupIds, anyRules, rule
    case blocklistIds, saveSetting, copyAside, deleteSetting, saveRule, saveRuleGroup, saveProfile, deleteRulesOfGroup, deleteRuleGroup, deleteRule
    case deleteAppGroup, deleteProfile, appGroup, ruleGroup, anyAppGroups, anyProfiles, ruleGroups, rules, appGroups, profiles, blocklists, entries
    case rulePlaces, deleteRuleAt, anyBlocklists, apps, saveApp, isRule, isRuleGroup, isAppGroup, profile, isProfile, blocklist, anyEntries
    case isBlocklist, connectionCount
}

enum SavedValue {
    case int(Int64)
    case real(Double)
    case text(String)
    case blob(Data)
    case null

    static func int(_ v: Int) -> SavedValue { .int(Int64(v)) }
    static func date(_ d: Date) -> SavedValue { .real(d.timeIntervalSince1970) }
    static func optionalText(_ s: String?) -> SavedValue { s.map(SavedValue.text) ?? .null }
    static func bool(_ b: Bool) -> SavedValue { .int(b ? 1 : 0) }
    static func optionalBool(_ b: Bool?) -> SavedValue { b.map(SavedValue.bool) ?? .null }

    fileprivate static func handed<T>(_ values: [SavedValue], _ body: (UnsafePointer<EngfValue>?) -> T) -> T {
        var block: [UInt8] = [], places: [Int] = [], handed: [EngfValue] = []
        places.reserveCapacity(values.count)
        handed.reserveCapacity(values.count)
        for value in values {
            let start = block.count
            places.append(start)
            var one = EngfValue()
            switch value {
            case .null: break
            case .int(let v): (one.kind, one.whole) = (1, v)
            case .real(let v): (one.kind, one.real) = (2, v)
            case .text(let v): one.kind = 3; block.append(contentsOf: v.utf8)
            case .blob(let v): one.kind = 4; block.append(contentsOf: v)
            }
            one.length = block.count - start
            handed.append(one)
        }
        return block.withUnsafeBufferPointer { block in
            if let start = block.baseAddress { for i in handed.indices { handed[i].bytes = start + places[i] } }
            return handed.withUnsafeBufferPointer { body($0.baseAddress) }
        }
    }
}

struct SavedRow {
    private let values: UnsafeBufferPointer<EngfValue>

    fileprivate init(_ values: UnsafeBufferPointer<EngfValue>) { self.values = values }

    private subscript(_ i: Int32) -> EngfValue { values.indices.contains(Int(i)) ? values[Int(i)] : EngfValue() }
    func int(_ i: Int32) -> Int64 { self[i].whole }
    func double(_ i: Int32) -> Double { self[i].real }
    func text(_ i: Int32) -> String {
        switch self[i].kind {
        case 1: String(int(i))
        case 2: String(double(i))
        default: String(decoding: bytes(i), as: UTF8.self)
        }
    }
    func optionalText(_ i: Int32) -> String? { isNull(i) ? nil : text(i) }
    func isNull(_ i: Int32) -> Bool { self[i].kind == 0 }
    func optionalBool(_ i: Int32) -> Bool? { isNull(i) ? nil : int(i) != 0 }
    func date(_ i: Int32) -> Date { Date(timeIntervalSince1970: double(i)) }
    func data(_ i: Int32) -> Data { self[i].kind < 3 ? Data(isNull(i) ? "".utf8 : text(i).utf8) : Data(bytes(i)) }
    private func bytes(_ i: Int32) -> UnsafeBufferPointer<UInt8> { UnsafeBufferPointer(start: self[i].bytes, count: self[i].length) }
}

final class StoreDatabase {
    private let held: OpaquePointer

    static var latestVersion: Int { engf_database_latest() }

    init(path: String, isReadOnly: Bool = false) throws {
        var path = path
        let access: UInt8 = path == ":memory:" ? 0 : isReadOnly ? 2 : 1
        let held = path.withUTF8 { engf_database_open($0.baseAddress, $0.count, access) }
        guard engf_database_code(held) == 0 else {
            defer { engf_database_close(held) }
            throw Self.error(held, "open \(path)")
        }
        self.held = held
    }

    deinit { engf_database_close(held) }

    func prepare(version: Int = latestVersion) throws { try check(engf_database_prepare(held, version), "prepare") }

    var hasWriteAheadLog: Bool { engf_database_has_log(held) }
    var version: Int { engf_database_version(held) }
    var depth: Int { Int(engf_database_depth(held)) }

    func rewrite() throws { try check(engf_database_rewrite(held), "VACUUM") }

    func emptyLog() throws -> Bool {
        var isEmpty = false
        try check(engf_database_empty_log(held, &isEmpty), "empty the log")
        return isEmpty
    }

    func copy(to url: URL) throws {
        var path = url.path
        try checkFile(path.withUTF8 { engf_database_copy(held, $0.baseAddress, $0.count) }, url, "VACUUM INTO ?")
    }

    func copySetup(of live: URL, to url: URL) throws {
        var (from, path) = (live.path, url.path)
        let code = from.withUTF8 { from in path.withUTF8 { engf_database_copy_setup(held, from.baseAddress, from.count, $0.baseAddress, $0.count) } }
        try checkFile(code, url, "copy of the setup")
    }


    enum Table: UInt8, CaseIterable { case ruleGroups, rules, appGroups, profiles }

    func save(_ table: Table, _ items: Data) throws {
        let code = items.withUnsafeBytes { engf_database_save_items(held, table.rawValue, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, Date().timeIntervalSince1970) }
        try check(code, "save \(table)")
    }

    func delete(_ table: Table, _ ids: [UUID]) throws {
        let ids = try JSONEncoder().encode(ids)
        try check(ids.withUnsafeBytes { engf_database_delete_items(held, table.rawValue, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }, "delete \(table)")
    }

    func replaceRules(groups: Data, rules: Data) throws {
        let code = groups.withUnsafeBytes { groups in rules.withUnsafeBytes { rules in
            engf_database_replace_rules(held, groups.bindMemory(to: UInt8.self).baseAddress, groups.count, rules.bindMemory(to: UInt8.self).baseAddress, rules.count, Date().timeIntervalSince1970)
        } }
        try check(code, "replace rules")
    }

    func deleteSetup() throws { try check(engf_database_delete_setup(held), "delete setup") }

    func save(setting key: String, _ value: String) throws {
        var (key, value) = (key, value)
        try check(key.withUTF8 { key in value.withUTF8 { engf_database_save_setting(held, key.baseAddress, key.count, $0.baseAddress, $0.count) } }, "save setting")
    }

    enum SettingMove: UInt8 { case delete, aside, back, accept }

    func move(setting key: String, _ change: SettingMove) throws {
        var key = key
        try check(key.withUTF8 { engf_database_move_setting(held, change.rawValue, $0.baseAddress, $0.count) }, "\(change) setting")
    }

    func save(blocklist list: Data, entries: BlocklistEntries?, droppingKey: Bool) throws {
        let texts = entries.map { $0.texts ?? TextList() }
        let code = list.withUnsafeBytes { list in
            func save(_ names: OpaquePointer?) -> Int32 {
                engf_database_save_blocklist(held, list.bindMemory(to: UInt8.self).baseAddress, list.count, names, droppingKey, Date().timeIntervalSince1970)
            }
            return texts?.withHandle(save) ?? save(nil)
        }
        try check(code, "save blocklist")
    }

    func deleteBlocklist(id: UUID) throws {
        var id = id.uuidString
        try check(id.withUTF8 { engf_database_delete_blocklist(held, $0.baseAddress, $0.count) }, "delete blocklist")
    }


    enum HistoryWrite: UInt8 { case traffic, flows, postures, entries, pruneFlows, prune, pruneLog, clear, forget, route, deletePostures }
    enum HistoryQuestion: UInt8 { case traffic, flows, postures, entries, entriesAfter, latestEntry, allowedServers }

    func write(_ what: HistoryWrite, _ block: RuleWire = RuleWire()) throws {
        try check(block.read { engf_database_write_history(held, what.rawValue, $0, $1) }, "write history: \(what)")
    }

    func read(_ what: HistoryQuestion, _ block: RuleWire = RuleWire()) throws -> [UInt8] {
        try check(block.read { engf_database_read_history(held, what.rawValue, $0, $1) }, "read history: \(what)")
        return WireReader.filled(room: engf_database_answer(held, nil, 0)) { engf_database_answer(held, $0, $1) }
    }

    func read<T>(_ what: HistoryQuestion, _ block: RuleWire = RuleWire(), _ row: (inout WireReader) -> T?) throws -> [T] {
        var reader = WireReader(try read(what, block)), rows: [T] = []
        while !reader.isAtEnd {
            guard let next = row(&reader) else { throw SQLiteError(code: Code.mismatch, message: "an answer that cannot be read", sql: "read history: \(what)") }
            rows.append(next)
        }
        return rows
    }

    func refresh(_ index: LogIndex, last: Date?) throws {
        try check(index.withHandle { engf_database_refresh_log(held, $0, last?.timeIntervalSince1970 ?? .nan) }, "refresh the log")
    }

    private func checkFile(_ code: Int32, _ url: URL, _ what: String) throws {
        guard code < 0 else { return try check(code, what) }
        let reason = POSIXErrorCode(rawValue: -code) ?? .EIO
        throw CocoaError(Self.kind(of: reason), userInfo: [NSFilePathErrorKey: url.path, NSUnderlyingErrorKey: POSIXError(reason)])
    }

    static func kind(of reason: POSIXErrorCode) -> CocoaError.Code {
        switch reason {
        case .ENOSPC, .EDQUOT: .fileWriteOutOfSpace
        case .EROFS: .fileWriteVolumeReadOnly
        case .EACCES, .EPERM: .fileWriteNoPermission
        default: .fileWriteUnknown
        }
    }

    static func removeUnfinishedCopies(beside database: URL) {
        var path = database.path
        path.withUTF8 { engf_database_tidy($0.baseAddress, $0.count) }
    }

    private func check(_ code: Int32, _ what: String) throws {
        guard code != 0 else { return }
        throw engf_database_code(held) == 0 ? SQLiteError(code: code, message: "not understood", sql: what) : Self.error(held, what)
    }

    private static func error(_ held: OpaquePointer, _ sql: String) -> SQLiteError {
        SQLiteError(code: engf_database_code(held), message: String(decoding: WireReader.filled { engf_database_message(held, $0, $1) }, as: UTF8.self), sql: sql)
    }


    func run(_ statement: Statement, _ values: [SavedValue] = []) throws {
        try check(SavedValue.handed(values) { engf_database_run(held, statement.rawValue, $0, values.count, 1) }, "\(statement)")
    }

    func run<T>(_ statement: Statement, for items: [T], _ values: (T) throws -> [SavedValue]) throws {
        let atOnce = 100
        for start in stride(from: 0, to: items.count, by: atOnce) {
            let part = items[start..<min(start + atOnce, items.count)], all = try part.flatMap(values)
            try check(SavedValue.handed(all) { engf_database_run(held, statement.rawValue, $0, all.count / part.count, part.count) }, "\(statement)")
        }
    }

    func query<T>(_ statement: Statement, _ values: [SavedValue] = [], _ map: (SavedRow) throws -> T) throws -> [T] {
        var found: [T] = [], failure: (any Error)?
        let code = withoutActuallyEscaping(map) { map in
            var take: (SavedRow) -> Bool = { row in
                do { found.append(try map(row)) } catch { failure = error }
                return failure == nil
            }
            return withUnsafeMutablePointer(to: &take) { take in
                SavedValue.handed(values) {
                    engf_database_each(held, statement.rawValue, $0, values.count, take) { take, values, count in
                        guard let take = take?.assumingMemoryBound(to: ((SavedRow) -> Bool).self) else { return false }
                        return take.pointee(SavedRow(UnsafeBufferPointer(start: values, count: count)))
                    }
                }
            }
        }
        if let failure { throw failure }
        try check(code, "\(statement)")
        return found
    }

    func transaction<T>(_ body: () throws -> T) throws -> T {
        try check(engf_database_begin(held), "BEGIN")
        let value: T
        do { value = try body() } catch {
            try check(engf_database_end(held, false), "ROLLBACK")
            throw error
        }
        try check(engf_database_end(held, true), "COMMIT")
        return value
    }
}
