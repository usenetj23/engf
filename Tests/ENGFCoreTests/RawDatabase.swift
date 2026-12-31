import Foundation
import SQLite3
@testable import ENGFCore


private let SQLITE_TRANSIENT_DESTRUCTOR = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

extension Store {
    var rawDatabase: SQLiteDatabase {
        get throws {
            guard let url else { throw SQLiteError(code: SQLITE_CANTOPEN, message: "a store in memory has no second connection", sql: "") }
            let raw = try SQLiteDatabase(path: url.path)
            try raw.execute("PRAGMA foreign_keys = ON")
            return raw
        }
    }
}

enum SQLValue {
    case int(Int64)
    case real(Double)
    case text(String)
    case blob(Data)
    case null

    static func int(_ v: Int) -> SQLValue { .int(Int64(v)) }
    static func date(_ d: Date) -> SQLValue { .real(d.timeIntervalSince1970) }
    static func optionalText(_ s: String?) -> SQLValue { s.map(SQLValue.text) ?? .null }
    static func bool(_ b: Bool) -> SQLValue { .int(b ? 1 : 0) }
    static func optionalBool(_ b: Bool?) -> SQLValue { b.map(SQLValue.bool) ?? .null }
}

struct SQLRow {
    fileprivate let stmt: OpaquePointer
    func int(_ i: Int32) -> Int64 { sqlite3_column_int64(stmt, i) }
    func double(_ i: Int32) -> Double { sqlite3_column_double(stmt, i) }
    func text(_ i: Int32) -> String { String(decoding: bytes(i), as: UTF8.self) }
    func optionalText(_ i: Int32) -> String? { sqlite3_column_type(stmt, i) == SQLITE_NULL ? nil : text(i) }
    func isNull(_ i: Int32) -> Bool { sqlite3_column_type(stmt, i) == SQLITE_NULL }
    func optionalBool(_ i: Int32) -> Bool? { isNull(i) ? nil : int(i) != 0 }
    func bytes(_ i: Int32) -> UnsafeBufferPointer<UInt8> {
        let start = sqlite3_column_text(stmt, i)
        return UnsafeBufferPointer(start: start, count: start == nil ? 0 : Int(sqlite3_column_bytes(stmt, i)))
    }
    func date(_ i: Int32) -> Date { Date(timeIntervalSince1970: double(i)) }
    func data(_ i: Int32) -> Data {
        guard let p = sqlite3_column_blob(stmt, i) else { return Data() }
        return Data(bytes: p, count: Int(sqlite3_column_bytes(stmt, i)))
    }
}

final class SQLiteDatabase {
    private let handle: OpaquePointer
    private var depth = 0

    init(path: String, isReadOnly: Bool = false) throws {
        var opened: OpaquePointer?
        let flags = (isReadOnly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE) | SQLITE_OPEN_FULLMUTEX
        let code = sqlite3_open_v2(path, &opened, flags, nil)
        guard code == SQLITE_OK, let opened else {
            sqlite3_close_v2(opened)
            throw SQLiteError(code: code, message: "", sql: "open")
        }
        handle = opened
        sqlite3_busy_timeout(handle, 3_000)
    }

    deinit { sqlite3_close_v2(handle) }

    func execute(_ sql: StaticString) throws {
        var err: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(handle, sql.description, nil, nil, &err)
        if rc != SQLITE_OK {
            let message = err.map { String(cString: $0) } ?? "unknown error"
            sqlite3_free(err)
            throw SQLiteError(code: rc, message: message, sql: sql.description)
        }
    }

    @discardableResult
    func run(_ sql: StaticString, _ params: [SQLValue] = []) throws -> Int {
        let stmt = try prepare(sql, params)
        defer { sqlite3_finalize(stmt) }
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE || rc == SQLITE_ROW else { throw error(rc, sql) }
        return Int(sqlite3_changes(handle))
    }

    func query<T>(_ sql: StaticString, _ params: [SQLValue] = [], _ map: (SQLRow) throws -> T) throws -> [T] {
        let stmt = try prepare(sql, params)
        defer { sqlite3_finalize(stmt) }
        var out: [T] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW { out.append(try map(SQLRow(stmt: stmt))) }
            else if rc == SQLITE_DONE { break }
            else { throw error(rc, sql) }
        }
        return out
    }

    func transaction<T>(_ body: () throws -> T) throws -> T {
        try execute(depth == 0 ? "BEGIN IMMEDIATE" : "SAVEPOINT inner_part")
        depth += 1
        defer { depth -= 1 }
        do {
            let value = try body()
            try execute(depth == 1 ? "COMMIT" : "RELEASE inner_part")
            return value
        } catch {
            try? execute(depth == 1 ? "ROLLBACK" : "ROLLBACK TO inner_part; RELEASE inner_part")
            throw error
        }
    }

    struct Reused {
        fileprivate let db: SQLiteDatabase
        fileprivate let stmt: OpaquePointer
        fileprivate let sql: StaticString
        func run(_ params: [SQLValue]) throws {
            defer { sqlite3_reset(stmt); sqlite3_clear_bindings(stmt) }
            try db.bind(stmt, params, sql)
            let rc = sqlite3_step(stmt)
            guard rc == SQLITE_DONE || rc == SQLITE_ROW else { throw db.error(rc, sql) }
        }
    }

    func reusing<T>(_ sql: StaticString, _ body: (Reused) throws -> T) throws -> T {
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        return try body(Reused(db: self, stmt: stmt, sql: sql))
    }

    private func prepare(_ sql: StaticString) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(handle, sql.description, -1, &stmt, nil)
        guard rc == SQLITE_OK, let stmt else { throw error(rc, sql) }
        return stmt
    }

    private func prepare(_ sql: StaticString, _ params: [SQLValue]) throws -> OpaquePointer {
        let stmt = try prepare(sql)
        do { try bind(stmt, params, sql) } catch { sqlite3_finalize(stmt); throw error }
        return stmt
    }

    fileprivate func bind(_ stmt: OpaquePointer, _ params: [SQLValue], _ sql: StaticString) throws {
        assert(params.count == Int(sqlite3_bind_parameter_count(stmt)), "\(params.count) values for the parameters of \(sql)")
        for (i, p) in params.enumerated() {
            let idx = Int32(i + 1)
            let brc: Int32
            switch p {
            case .int(let v): brc = sqlite3_bind_int64(stmt, idx, v)
            case .real(let v): brc = sqlite3_bind_double(stmt, idx, v)
            case .text(let v):
                brc = v.withCString { sqlite3_bind_text64(stmt, idx, $0, sqlite3_uint64(v.utf8.count), SQLITE_TRANSIENT_DESTRUCTOR, UInt8(SQLITE_UTF8)) }
            case .blob(let v) where v.isEmpty:
                brc = sqlite3_bind_zeroblob(stmt, idx, 0)
            case .blob(let v):
                brc = v.withUnsafeBytes { sqlite3_bind_blob64(stmt, idx, $0.baseAddress, sqlite3_uint64($0.count), SQLITE_TRANSIENT_DESTRUCTOR) }
            case .null: brc = sqlite3_bind_null(stmt, idx)
            }
            guard brc == SQLITE_OK else { throw error(brc, sql) }
        }
    }

    fileprivate func error(_ code: Int32, _ sql: StaticString) -> SQLiteError {
        SQLiteError(code: code, message: String(cString: sqlite3_errmsg(handle)), sql: sql.description)
    }
}
