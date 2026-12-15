import Foundation
import Testing
import ENGFCore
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
}
