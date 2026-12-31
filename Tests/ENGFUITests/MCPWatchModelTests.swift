import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("MCP server findings in the app") struct MCPWatchModelTests {
    private func print(_ name: String, _ args: [String]) -> MCPFingerprint {
        MCPWatch.fingerprint(of: MCPServer(name: name, client: "Cursor", command: "npx", arguments: args, url: "", environmentKeys: [], file: "/f"), executable: nil)
    }

    @Test func seedsSilentlyThenRaisesAFindingForAChange() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()
        let now = Date()
        m.applyMCP([print("a", ["pkg-mcp@1"])], now: now)
        #expect(m.stickyAlerts.values.filter { $0.kind == .mcpServer }.isEmpty && m.mcpFingerprints?.count == 1)
        m.applyMCP([print("a", ["pkg-mcp@2"]), print("b", ["other-mcp"])], now: now)
        let found = m.stickyAlerts.values.filter { $0.kind == .mcpServer }.sorted { $0.entity < $1.entity }
        #expect(found.count == 2 && found[0].message.hasPrefix("MCP server changed: a") && found[1].message.hasPrefix("MCP server added: b"))
        #expect(found.allSatisfy { $0.severity == .warning })
        await m.stop()
    }

    @Test func keysAnOlderVersionStoredAreMaskedAndToldOnce() async throws {
        let store = try Store(location: .memory)
        var old = print("a", ["--token", "abc123def"])
        old.arguments = ["--token", "abc123def"]; old.masking = nil
        try await store.setSetting(StoreKey.mcpFingerprints, String(decoding: JSONEncoder().encode([old.id: old]), as: UTF8.self))
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-mcp-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        m.auditLog = AuditLog(url: folder.appendingPathComponent("audit.log"))
        m.raiseSticky(SecurityAlert(kind: .mcpServer, severity: .warning, message: "abc123def", entity: "a (\(old.client))", appNames: [], occurredAt: Date()))
        m.applyMCP([print("a", ["--token", "***"])], now: Date())
        let found = m.stickyAlerts.values.filter { $0.kind == .mcpServer }
        #expect(found.count == 1 && found.first?.message.contains("Change the key") == true && found.first?.message.contains("abc123") == false)
        m.applyMCP([print("a", ["--token", "***", "-v"])], now: Date())
        #expect(m.stickyAlerts.values.filter { $0.kind == .mcpServer }.count == 2)
        try await waitUntil { m.mcpCleanup == nil }
        await m.stop()
        #expect(try await store.setting(StoreKey.mcpCleanup) == "")
        let kept = try #require(try await store.setting(StoreKey.mcpFingerprints))
        #expect(!kept.contains("abc123") && kept.contains("***"))
        #expect(try await store.setting(StoreKey.mcpUnread) == "[]")
        m.auditLog?.flush()
        let written = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).map { try String(contentsOf: $0, encoding: .utf8) }.joined()
        #expect(written.components(separatedBy: "mcp keys masked").count == 2 && !written.contains("abc123"))
        #expect(written.components(separatedBy: "mcp keys removed from the database").count == 2)
    }

    private func waitUntil(_ isTrue: () -> Bool) async throws {
        for _ in 0..<1000 where !isTrue() { try await Task.sleep(for: .milliseconds(10)) }
        #expect(isTrue())
    }

    @Test func aCleanupThatFailedIsTriedAgainAtTheNextStart() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-mcp-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let url = folder.appendingPathComponent("engf.sqlite"), store = try Store(location: .file(url))
        var old = print("a", ["--token", "abc123def"])
        old.arguments = ["--token", "abc123def"]; old.masking = nil
        try await store.setSetting(StoreKey.mcpFingerprints, String(decoding: JSONEncoder().encode([old.id: old]), as: UTF8.self))
        func model(_ store: Store) -> AppModel {
            let m = AppModel(store: store)
            m.watchesNetwork = false; m.loginItem = NoLoginItem()
            m.auditLog = AuditLog(url: folder.appendingPathComponent("audit.log"))
            return m
        }
        func isAudited(_ m: AppModel) throws -> Bool {
            m.auditLog?.flush()
            return try String(contentsOf: folder.appendingPathComponent("audit.log"), encoding: .utf8).contains("mcp keys removed from the database")
        }
        let first = model(store)
        await first.start()
        let reader = try SQLiteDatabase(path: url.path)
        try reader.execute("BEGIN")
        _ = try reader.query("SELECT COUNT(*) FROM settings", []) { $0.int(0) }
        first.applyMCP([print("a", ["--token", "***"])], now: Date())
        await first.stop()
        #expect(first.lastError == nil && first.mcpCleanup == ["Cursor: a"])
        #expect(try await store.setting(StoreKey.mcpCleanup) == "[\"Cursor: a\"]")
        #expect(try !isAudited(first))
        #expect(first.stickyAlerts.values.filter { $0.id.hasSuffix("|key") }.count == 1)
        try reader.execute("COMMIT")

        let second = model(try Store(location: .file(url)))
        await second.start()
        try await waitUntil { second.mcpCleanup == nil && second.mcpCleanupTriedAt != .distantPast }
        await second.stop()
        #expect(try isAudited(second))
        #expect(try await second.store.setting(StoreKey.mcpCleanup) == "")
        for file in ["engf.sqlite", "engf.sqlite-wal"] {
            #expect((try? Data(contentsOf: folder.appendingPathComponent(file)))?.range(of: Data("abc123".utf8)) == nil)
        }
    }

    @Test func aFullDiskIsNotedOnceAndTheCleanupStaysDue() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-mcp-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let m = AppModel(store: try Store(location: .memory)), now = Date()
        m.auditLog = AuditLog(url: folder.appendingPathComponent("audit.log"))
        m.mcpCleanup = ["Cursor: a"]
        m.mcpCleanupTriedAt = now
        for _ in 0..<3 { m.mcpCleanedUp(.noRoom, triedAt: now) }
        #expect(m.mcpCleanup == ["Cursor: a"])
        m.auditLog?.flush()
        let written = try String(contentsOf: folder.appendingPathComponent("audit.log"), encoding: .utf8)
        #expect(written.components(separatedBy: "no room on the disk").count == 2 && !written.contains("mcp keys removed"))
    }

    @Test func whatWasNoSureKeyIsRemovedSilently() async throws {
        let store = try Store(location: .memory)
        var old = print("a", ["x"])
        old.arguments = ["a1B2c3D4e5F6g7H8i9J0k1L2"]; old.masking = nil
        try await store.setSetting(StoreKey.mcpFingerprints, String(decoding: JSONEncoder().encode([old.id: old]), as: UTF8.self))
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()
        m.applyMCP([print("a", ["***"])], now: Date())
        #expect(m.mcpCleanup == [] && m.stickyAlerts.values.filter { $0.kind == .mcpServer }.isEmpty)
        try await waitUntil { m.mcpCleanup == nil }
        await m.stop()
        #expect(try await store.setting(StoreKey.mcpCleanup) == "")
    }

    @Test func aFileThatCannotBeReadRaisesNothing() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()
        let problem = MCPSettingsProblem(kind: .fileUnreadable, client: "Cursor", file: "/f")
        m.applyMCP([], problems: [problem], now: Date())
        m.applyMCP([print("a", ["pkg-mcp@1"])], now: Date())
        #expect(m.stickyAlerts.values.filter { $0.kind == .mcpServer }.isEmpty && m.mcpFingerprints?.count == 1)
        m.applyMCP([], problems: [problem], now: Date())
        #expect(m.mcpFingerprints?.count == 1)
        await m.stop()
    }
}
