import Foundation
import Testing
@testable import ENGFCore

@Suite("MCP configuration hints") struct MCPHintsTests {
    private static let key = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"

    private func json(_ text: String) -> [MCPServer] { MCPConfig.parse(json: text, client: "Claude Desktop", file: "/f") }

    @Test func readsHintsFromJSONSettings() throws {
        let servers = json("""
        {"mcpServers": {
          "a": {"command": "npx", "args": ["-y", "@org/pkg"], "env": {"GITHUB_TOKEN": "\(Self.key)", "REGION": "eu", "PORT": 1}},
          "b": {"type": "http", "url": "http://mcp.example.com/mcp", "headers": {"Authorization": "Bearer \(Self.key)"}},
          "c": {"command": "npx", "args": ["-y", "@org/pkg@1.2.3"], "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}
        }}
        """)
        #expect(servers.map { $0.hints.map(\.text) } == [
            ["Package without a fixed version: @org/pkg", "Key written in the settings file, environment variable GITHUB_TOKEN"],
            ["Address without encryption (HTTP): mcp.example.com", "Key written in the settings file, header Authorization"],
            [],
        ])
        #expect(!String(describing: servers).contains("ghp_"))
    }

    @Test func readsTheFormsOfOtherEditors() {
        #expect(json(#"{"inputs": [{"id": "k", "password": true}], "servers": {"a": {"url": "https://a.example/mcp", "headers": {"X-Api-Key": "${input:k}"}}}}"#).map(\.hints) == [[]])
        #expect(json(#"{"context_servers": {"files": {"command": {"path": "npx", "args": ["-y", "server-filesystem@1.0.0", "/"]}}}}"#).map(\.hints) == [[MCPHint(kind: .wholeDisk, detail: "/")]])
        #expect(json(#"{"mcpServers": {"a": {"url": "http://192.168.1.5/mcp"}}}"#).map(\.hints) == [[MCPHint(kind: .plainHTTPLocal, detail: "192.168.1.5")]])
    }

    @Test func readsHintsFromCodexSettings() {
        let servers = MCPConfig.parse(toml: """
        [mcp_servers.a]
        command = "uvx"
        args = ["mcp-server-git"]
        env = { "API_TOKEN" = "\(Self.key)", REGION = "eu" }

        [mcp_servers.b]
        url = "https://mcp.example.com/mcp"
        bearer_token_env_var = "MY_TOKEN"

        [mcp_servers.b.http_headers]
        "X-Api-Key" = "\(Self.key)"

        [mcp_servers.c]
        command = "uvx"
        args = ["mcp-server-git==1.2.3"]

        [mcp_servers.c.env]
        API_TOKEN = "\(Self.key)"
        """, client: "Codex", file: "/f")
        #expect(servers.map(\.name) == ["a", "b", "c"])
        #expect(servers.map(\.hints) == [
            [MCPHint(kind: .package, detail: "mcp-server-git"), MCPHint(kind: .keyInEnvironment, detail: "API_TOKEN")],
            [MCPHint(kind: .keyInHeader, detail: "X-Api-Key")],
            [MCPHint(kind: .keyInEnvironment, detail: "API_TOKEN")],
        ])
        #expect(!String(describing: servers).contains("ghp_"))
    }

    @Test func aKeyInOneArgumentWithItsNameIsMasked() {
        let servers = json(#"{"mcpServers": {"a": {"command": "npx", "args": ["mcp-remote@1.2.3", "https://a.example/mcp", "--header", "Authorization: Bearer abc123def456"]}}}"#)
        #expect(servers.first?.arguments == ["mcp-remote@1.2.3", "https://a.example/mcp", "--header", "Authorization: ***"])
        #expect(servers.first?.hints == [MCPHint(kind: .keyInArgument, detail: "Authorization")])
    }

    private func fingerprint(_ arguments: [String], hints: [MCPHint]? = nil) -> MCPFingerprint {
        var print = MCPWatch.fingerprint(of: MCPServer(name: "a", client: "Cursor", command: "npx", arguments: arguments, url: "", environmentKeys: [], file: "/f"), executable: nil)
        print.hints = hints
        return print
    }

    private func compare(_ before: MCPFingerprint, _ now: MCPFingerprint) -> [MCPWatch.Change] {
        MCPWatch.compare(previous: [before.id: before], current: [now]).changes
    }

    @Test func hintsComeWithANewOrChangedServerAndAreNoChangeAlone() throws {
        let hint = MCPHint(kind: .package, detail: "pkg")
        let added = try #require(MCPWatch.compare(previous: [:], current: [fingerprint(["pkg"], hints: [hint])]).changes.first)
        #expect(added.details.last == hint.text)
        #expect(MCPWatch.alert(for: added, at: Fx.t0).severity == .warning)
        #expect(compare(fingerprint(["pkg"]), fingerprint(["pkg"], hints: [hint])).isEmpty)
        #expect(compare(fingerprint(["pkg@1.0.0"]), fingerprint(["pkg"], hints: [hint])).first?.details == ["Arguments: pkg@1.0.0 became pkg", hint.text])
    }

    @Test func fingerprintsOfOlderVersionsAreRead() throws {
        let old = #"{"id":"i","name":"a","client":"c","file":"/f","command":"npx","arguments":[],"url":"","environmentKeys":[]}"#
        #expect(try JSONDecoder().decode(MCPFingerprint.self, from: Data(old.utf8)).hints == nil)
        #expect(try JSONDecoder().decode(MCPFingerprint.self, from: Data(old.utf8)).masking == nil)
        let hint = MCPHint(kind: .wholeHome, detail: "~")
        #expect(try JSONDecoder().decode(MCPHint.self, from: JSONEncoder().encode(hint)) == hint)
    }

    @Test func aFindingWithHintsIsShownInPolish() throws {
        let hints = MCPHint.Kind.allCases.map { MCPHint(kind: $0, detail: $0 == .keyInArgumentAt ? "0" : "x") } + [MCPHint(kind: .keyInArgumentAt, detail: "3")]
        for hint in hints {
            #expect(Localization.$taskLanguage.withValue("pl") { shown(hint.text) } != hint.text, "\(hint.text)")
        }
        let change = MCPWatch.Change(kind: .added, server: fingerprint(["@org/pkg"]), details: ["Starts: npx @org/pkg", MCPHint(kind: .package, detail: "@org/pkg").text])
        let text = Localization.$taskLanguage.withValue("pl") { shown(MCPWatch.alert(for: change, at: Fx.t0).message) }
        #expect(text.contains("Dodano serwer MCP") && text.contains("Pakiet bez ustalonej wersji: @org/pkg"), "\(text)")
    }

    @Test func tooMuchToLookAtIsMaskedWhole() {
        #expect(SecretRedactor.redact([String(repeating: "a", count: 9 << 20), "b"]) == ["***", "***"])
        #expect(SecretRedactor.redact([String]()).isEmpty && SecretRedactor.redact([""]) == [""] && SecretRedactor.redact("") == "")
    }
}
