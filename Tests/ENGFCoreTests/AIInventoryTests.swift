import Foundation
import Testing
@testable import ENGFCore

@Suite("AI inventory") struct AIInventoryTests {
    private let claude = AppIdentity(name: "claude", path: "/Users/me/.local/share/claude/versions/2.1.341",
                                     signing: CodeSigning(kind: .developerID, signerName: "Anthropic", teamID: "TEAM123456", identifier: "com.anthropic.claude-code"))

    private func flow(_ app: AppIdentity, _ host: String, sent: UInt64, seen: Double) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: host, ip: "203.0.113.9", port: 443, transport: .tcp), bytesSent: sent, bytesReceived: sent * 2,
                   firstSeen: Fx.t0, lastSeen: Fx.t0.addingTimeInterval(seen), verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: ""))
    }

    private func build(servers: [MCPServer] = [], connections: [Connection]) -> AIInventory {
        AIInventory.build(servers: servers, fingerprints: [:], connections: connections,
                          rules: { app in [AIInventory.RuleLine(sentence: "Allow \(app.name)", action: "allow", group: "Work", enabled: true)] }, now: Fx.t0)
    }

    @Test func anAgentCarriesItsVersionSignatureProvidersAndRules() throws {
        let inventory = build(connections: [flow(claude, "api.anthropic.com", sent: 100, seen: 10), flow(claude, "api.anthropic.com", sent: 50, seen: 90),
                                            flow(claude, "evil.example", sent: 9, seen: 5),
                                            flow(AppIdentity(name: "Slack", path: "/Applications/Slack.app", signing: .apple), "api.anthropic.com", sent: 1, seen: 1)])
        let agent = try #require(inventory.agents.first)
        #expect(inventory.agents.count == 1 && agent.name == "Claude Code")
        #expect(agent.version == "2.1.341" && agent.signature?.kind == "developer-id" && agent.signature?.teamID == "TEAM123456")
        let provider = try #require(agent.providers.first)
        #expect(agent.providers.count == 1 && provider.name == "Anthropic" && provider.bytesSent == 150 && provider.bytesReceived == 300)
        #expect(provider.connections == 2 && provider.lastSeen == Fx.t0.addingTimeInterval(90))
        #expect(agent.rules.map(\.sentence) == ["Allow claude"])
    }

    @Test func mcpServersAreListedByClientWithoutEnvironmentValues() throws {
        let json = #"{"mcpServers": {"db": {"command": "/usr/bin/true", "args": ["--token=abc123secretvalue"], "env": {"DB_PASSWORD": "hunter2-secret"}}}}"#
        let servers = MCPConfig.parse(json: json, client: "Claude Code", file: "/Users/me/.claude.json")
        let inventory = build(servers: servers, connections: [])
        let agent = try #require(inventory.agents.first)
        #expect(agent.name == "Claude Code" && agent.path == nil && agent.mcpServers == [servers[0].id] && agent.rules.isEmpty)
        let text = String(decoding: inventory.json(), as: UTF8.self)
        #expect(text.contains("DB_PASSWORD") && !text.contains("hunter2") && !text.contains("abc123secretvalue"))
        #expect(inventory.mcpServers[0].type == "program" && inventory.mcpServers[0].environmentNames == ["DB_PASSWORD"])
    }

    @Test func theDocumentIsStableJSONWithASchemaVersion() throws {
        let inventory = build(connections: [flow(claude, "api.anthropic.com", sent: 1, seen: 1)])
        let object = try #require(try JSONSerialization.jsonObject(with: inventory.json()) as? [String: Any])
        #expect(object["schemaVersion"] as? Int == 1 && object["generatedAt"] is String && (object["agents"] as? [Any])?.count == 1)
        let first = inventory.json()
        let second = inventory.json()
        #expect(first == second)
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        #expect(try decoder.decode(AIInventory.self, from: inventory.json()).agents == inventory.agents)
    }

    @Test func versionsComeFromTheFolderOrTheBundle() {
        #expect(AIInventory.version(of: "/opt/homebrew/Cellar/codex/0.4.1/bin/codex") == "0.4.1")
        #expect(AIInventory.version(of: "/usr/local/bin/aider") == nil)
        #expect(AIInventory.version(of: "/Applications/Nonexistent.app/Contents/MacOS/x") == nil)
    }
}
