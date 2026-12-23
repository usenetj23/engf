import Foundation
import SQLite3

enum MacPortsRegistry {
    static let prefix = "/opt/local/"
    static let defaultRegistry = "/opt/local/var/macports/registry/registry.db"

    private static let query: StaticString = """
        SELECT p.name, p.version, p.revision, p.date FROM files f JOIN ports p ON p.id = f.id \
        WHERE f.actual_path = ?1 AND f.active = 1 AND p.state = 'installed' LIMIT 1
        """

    static let progressInterval: Int32 = 1_000
    static let maximumProgressCalls = 10_000

    private static let tablesQuery: StaticString = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('files', 'ports')"

    static func package(forPath path: String, registry: String = defaultRegistry) -> PackageOrigin? {
        guard path.hasPrefix(prefix), !path.contains("/../"), FileManager.default.isReadableFile(atPath: registry) else { return nil }
        let steps = UnsafeMutablePointer<Int>.allocate(capacity: 1)
        steps.initialize(to: 0)
        defer { steps.deallocate() }
        var database: OpaquePointer?
        defer { sqlite3_close_v2(database) }
        guard sqlite3_open_v2(registry, &database, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, nil) == SQLITE_OK, let database else { return nil }
        sqlite3_busy_timeout(database, 100)
        guard sqlite3_exec(database, "PRAGMA trusted_schema = OFF", nil, nil, nil) == SQLITE_OK, registerVersionCollation(database) else { return nil }
        sqlite3_progress_handler(database, progressInterval, { steps in
            guard let steps else { return 1 }
            let count = steps.assumingMemoryBound(to: Int.self)
            count.pointee += 1
            return count.pointee > MacPortsRegistry.maximumProgressCalls ? 1 : 0
        }, steps)
        guard hasPlainTables(database) else { return nil }
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        guard prepare(query, in: database, into: &statement) == SQLITE_OK, let statement else { return nil }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        guard sqlite3_bind_text(statement, 1, path, -1, transient) == SQLITE_OK, sqlite3_step(statement) == SQLITE_ROW,
              let name = text(statement, 0), let version = text(statement, 1) else { return nil }
        let revision = sqlite3_column_type(statement, 2) == SQLITE_INTEGER ? sqlite3_column_int64(statement, 2) : 0
        let seconds = sqlite3_column_type(statement, 3) == SQLITE_INTEGER ? sqlite3_column_int64(statement, 3) : 0
        return PackageOrigin(manager: .macPorts, name: name, version: "\(version)_\(revision)",
                             installedAt: seconds > 0 ? Date(timeIntervalSince1970: TimeInterval(seconds)) : nil)
    }

    private static let maximumTextBytes = 128

    private static func prepare(_ sql: StaticString, in database: OpaquePointer, into statement: inout OpaquePointer?) -> Int32 {
        sql.withUTF8Buffer { text in
            text.withMemoryRebound(to: CChar.self) { sqlite3_prepare_v2(database, $0.baseAddress, Int32($0.count), &statement, nil) }
        }
    }

    private static func hasPlainTables(_ database: OpaquePointer) -> Bool {
        var statement: OpaquePointer?
        defer { sqlite3_finalize(statement) }
        guard prepare(tablesQuery, in: database, into: &statement) == SQLITE_OK, let statement, sqlite3_step(statement) == SQLITE_ROW else { return false }
        return sqlite3_column_int(statement, 0) == 2
    }

    private static func text(_ statement: OpaquePointer, _ column: Int32) -> String? {
        guard let bytes = sqlite3_column_text(statement, column) else { return nil }
        let count = Int(sqlite3_column_bytes(statement, column))
        guard count > 0, count <= maximumTextBytes else { return nil }
        let text = String(decoding: UnsafeBufferPointer(start: bytes, count: count), as: UTF8.self)
        return text.unicodeScalars.allSatisfy({ $0.properties.generalCategory != .control && $0.properties.generalCategory != .format }) ? text : nil
    }

    static func registerVersionCollation(_ database: OpaquePointer) -> Bool {
        sqlite3_create_collation_v2(database, "VERSION", SQLITE_UTF8, nil, { _, leftCount, left, rightCount, right in
            let common = Int(min(leftCount, rightCount))
            let order = common == 0 ? 0 : memcmp(left, right, common)
            return order != 0 ? order : leftCount < rightCount ? -1 : leftCount == rightCount ? 0 : 1
        }, nil) == SQLITE_OK
    }
}
