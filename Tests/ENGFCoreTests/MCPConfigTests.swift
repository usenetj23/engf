import Foundation
import Testing
@testable import ENGFCore

extension MCPConfig {
    static func parse(json text: String, client: String, file: String) -> [MCPServer] { read(Data(text.utf8), isTOML: false, client: client, file: file).servers }
    static func parse(toml text: String, client: String, file: String) -> [MCPServer] { read(Data(text.utf8), isTOML: true, client: client, file: file).servers }
}

@Suite("MCP configuration files") struct MCPConfigTests {
    private func json(_ entry: String) -> [MCPServer] {
        MCPConfig.parse(json: "{\"mcpServers\": {\"a\": \(entry)}}", client: "Cursor", file: "/f")
    }
    private func toml(_ text: String) -> [MCPServer] { MCPConfig.parse(toml: text, client: "Codex", file: "/f") }

    private func written(_ server: MCPServer) throws -> String {
        let print = MCPWatch.fingerprint(of: server, executable: nil)
        var before = print
        before.arguments = ["x"]; before.url = "https://old.example"; before.environmentKeys = []
        let changes = MCPWatch.compare(previous: [:], current: [print]).changes + MCPWatch.compare(previous: [print.id: before], current: [print]).changes
        #expect(changes.count == 2)
        return try String(decoding: JSONEncoder().encode(print), as: UTF8.self) + String(describing: server)
            + changes.map { MCPWatch.alert(for: $0, at: Fx.t0).message + $0.details.joined() }.joined()
    }

    static let arguments: [([String], [String])] = [
        (["-c", "tool -H 'Authorization: Basic dXNlcjpwYXNz'"], ["dXNl"]),
        (["-c", "tool -H \"Authorization: Token abc123def456\""], ["abc123"]),
        (["Authorization:", "Bearer", "abc123def456"], ["abc123"]),
        (["-c", "tool --token abcde x"], ["abcde"]),
        (["-c", "mysql --password example1 x"], ["example1"]),
        (["-c", "tool --token \"abc 123 def\""], ["abc", "123"]),
        (["--header", "X-Api-Key: ab cd1234567"], ["cd1234567"]),
        (["--header", "Authorization: Token example-abc123def"], ["abc123def"]),
        (["--header", "X-Auth: abc123def"], ["abc123def"]),
        (["user:hunter2@db.example:5432/x"], ["hunter2"]),
        (["--user", "admin:hunter2"], ["hunter2"]),
        (["--token", "abcde"], ["abcde"]),
        (["--token", "changeme"], ["changeme"]),
        (["--token", "abc 123 def"], ["abc", "123"]),
    ]

    @Test(arguments: arguments) func aKeyInArgumentsIsNeverWritten(_ given: [String], _ gone: [String]) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        let list = String(decoding: try encoder.encode(given), as: UTF8.self)
        for server in try [#require(json("{\"command\": \"run\", \"args\": \(list)}").first), #require(toml("[mcp_servers.a]\ncommand = \"run\"\nargs = \(list)").first)] {
            let text = try written(server)
            for part in gone { #expect(!text.contains(part), "\(given)") }
        }
    }

    @Test func aNameOfAVariableThatIsAKeyIsNeverWritten() throws {
        let key = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        let server = try #require(json("{\"command\": \"run\", \"env\": {\"\(key)\": \"x\", \"REGION\": \"eu\"}}").first)
        #expect(try !written(server).contains("ghp_"))
        #expect(server.environmentKeys == ["***", "REGION"])
        let pem = try #require(toml("""
        [mcp_servers.a]
        command = "run"
        [mcp_servers.a.env]
        KEY = \"""
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBg=
        Qx7zAb = 1
        -----END PRIVATE KEY-----
        \"""
        REGION = "eu"
        """).first)
        let text = try written(pem)
        #expect(!text.contains("MIIE") && !text.contains("Qx7z"))
        #expect(pem.environmentKeys == ["KEY", "REGION"])
    }

    @Test(arguments: [
        "[mcp_servers.a]\ncommand = \"run\"\nargs = [\"it\\\"s\"]\n[mcp_servers.b]\ncommand = \"run\"",
        "[ mcp_servers.a ]\ncommand = \"run\"\n[ mcp_servers . b ]\ncommand = \"run\"",
        "[mcp_servers]\na = { command = \"run\" }\nb = { command = \"run\", args = [\"x\"] }",
        "[mcp_servers.a]\ncommand = '''run'''\n[mcp_servers.b]\ncommand = '''\nrun'''",
        "[mcp_servers.a]\ncommand = \"run\"\nenv.KEY = \"x\"\n[mcp_servers.b]\ncommand = \"\\u0072un\"",
        "[mcp_servers.a.env]\nKEY = \"x\"\n[mcp_servers.a]\ncommand = \"run\"\n[mcp_servers.b]\ncommand = \"run\"",
        "mcp_servers.a.command = \"run\"\nmcp_servers.\"b\".command = \"run\"",
    ]) func everyServerOfATOMLFileIsFound(_ text: String) {
        let servers = toml(text)
        #expect(servers.map(\.name) == ["a", "b"])
        #expect(servers.map(\.command) == ["run", "run"])
    }

    @Test func aNumberAmongTheArgumentsKeepsTheOthers() {
        #expect(json("{\"command\": \"run\", \"args\": [\"--port\", 8080, true]}").first?.arguments == ["--port", "8080", "true"])
    }

    @Test func manyTablesTakeLittleTime() {
        let text = (0..<20_000).map { "[mcp_servers.s\($0)]\ncommand = \"run\"" }.joined(separator: "\n")
        let start = ContinuousClock.now
        _ = toml(text)
        #expect(ContinuousClock.now - start < .seconds(5))
    }

    @Test func aChangeBesideAKeyIsSeen() throws {
        func arguments(_ text: String) throws -> [String] { try #require(json("{\"command\": \"run\", \"args\": [\"\(text)\"]}").first).arguments }
        #expect(try arguments("--endpoint=https://u:pw@a.example/x") != arguments("--endpoint=https://u:pw@b.example/x"))
        #expect(try arguments("tool --token 'abc' --mode safe") != arguments("tool --token 'abc' --mode unsafe"))
    }


    private func home(_ files: [String: Data]) throws -> URL {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("engf-mcp-\(UUID().uuidString)")
        for (path, data) in files {
            let url = home.appendingPathComponent(path)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url)
        }
        return home
    }

    @Test func aFileThatCannotBeReadIsAProblemAndOneThatIsMissingIsNone() throws {
        let home = try home([".cursor/mcp.json": Data("{".utf8), ".codex/config.toml": Data(repeating: 10, count: 1 << 20 + 1),
                             ".gemini/settings.json": Data(repeating: 32, count: MCPConfig.maximumBytes + 1),
                             ".lmstudio/real.json": Data(#"{"mcpServers": {"a": {"command": "run"}, "b": 1}}"#.utf8)])
        defer { try? FileManager.default.removeItem(at: home) }
        try FileManager.default.createSymbolicLink(at: home.appendingPathComponent(".lmstudio/mcp.json"), withDestinationURL: home.appendingPathComponent(".lmstudio/real.json"))
        try #require(mkfifo(home.appendingPathComponent(".claude.json").path, 0o600) == 0)
        let reading = MCPConfig.load(home: home)
        #expect(reading.servers.map(\.name) == ["a"])
        #expect(reading.problems.map(\.client) == ["Claude Code", "Cursor", "Codex", "Gemini CLI", "LM Studio"])
        #expect(reading.problems.map(\.kind) == [.fileUnreadable, .fileUnreadable, .fileTooLarge, .fileTooLarge, .entryUnreadable])
        #expect(reading.problems.last?.name == "b")
    }

    private func print(_ name: String, file: String = "/f", arguments: [String] = ["x"], masking: Int? = MCPWatch.masking) -> MCPFingerprint {
        var print = MCPWatch.fingerprint(of: MCPServer(name: name, client: "Codex", command: "run", arguments: arguments, url: "", environmentKeys: [], file: file), executable: nil)
        print.masking = masking
        return print
    }
    private func stored(_ prints: MCPFingerprint...) -> [String: MCPFingerprint] { Dictionary(uniqueKeysWithValues: prints.map { ($0.id, $0) }) }

    @Test func whatCannotBeReadKeepsItsFingerprintsAndIsNotNewLater() {
        let known = stored(print("a"), print("b"), print("c", file: "/g"))
        let file = MCPSettingsProblem(kind: .fileTooLarge, client: "Codex", file: "/f")
        let broken = MCPWatch.compare(previous: known, current: [print("c", file: "/g")], problems: [file])
        #expect(broken.changes.isEmpty && broken.stored == known)
        let entry = MCPSettingsProblem(kind: .entryUnreadable, client: "Codex", file: "/f", name: "b")
        #expect(MCPWatch.compare(previous: known, current: [print("a")], problems: [entry]).stored.keys.sorted() == [print("a").id, print("b").id])
        let again = MCPWatch.compare(previous: broken.stored, current: [print("a", arguments: ["y"]), print("b"), print("c", file: "/g"), print("d")], unread: broken.unread)
        #expect(again.changes.map(\.id).sorted() == ["added|" + print("d").id, "changed|" + print("a").id])
    }

    @Test func aFileThatWasUnreadableAtTheFirstRunIsRecordedOnce() {
        let file = MCPSettingsProblem(kind: .fileUnreadable, client: "Codex", file: "/f"), entry = MCPSettingsProblem(kind: .entryUnreadable, client: "Codex", file: "/g", name: "b")
        let first = MCPWatch.compare(previous: nil, current: [], problems: [file, entry], unread: nil)
        #expect(first.unread == ["/f", print("b", file: "/g").id])
        let still = MCPWatch.compare(previous: first.stored, current: [], problems: [file], unread: first.unread)
        #expect(still.unread == ["/f"])
        let read = MCPWatch.compare(previous: still.stored, current: [print("a")], unread: still.unread)
        #expect(read.changes.isEmpty && read.stored.count == 1 && read.unread.isEmpty)
        #expect(MCPWatch.compare(previous: read.stored, current: [print("a"), print("b")], unread: read.unread).changes.count == 1)
    }


    @Test func theUpdateReportsNoChangeAndTellsWhichKeysWereStored() throws {
        let clear = print("a", arguments: ["--header", "X-Auth: abc123def"], masking: nil), plain = print("b", masking: nil)
        let now = [print("a", arguments: ["--header", "X-Auth: ***"]), print("b"), print("lost", file: "/config.toml")]
        let outcome = MCPWatch.compare(previous: stored(clear, plain), current: now, unread: nil)
        #expect(outcome.changes.isEmpty && outcome.exposed.map(\.server.name) == ["a"] && !outcome.exposed[0].isSure)
        #expect(try !String(decoding: JSONEncoder().encode(outcome.stored), as: UTF8.self).contains("abc123"))
        let alert = MCPWatch.exposureAlert(for: outcome.exposed[0], at: Fx.t0)
        #expect(!alert.message.contains("Change the key"))
        #expect(MCPWatch.exposureAlert(for: .init(server: clear, isSure: true), at: Fx.t0).message.contains("Change the key"))
        #expect(alert.message.contains("a for Codex") && !alert.message.contains("abc123") && alert.severity == .warning)
        #expect(MCPWatch.compare(previous: outcome.stored, current: now, unread: outcome.unread).exposed.isEmpty)
        let changed = MCPWatch.compare(previous: stored(clear), current: [print("a", arguments: ["--header", "X-Auth: ***", "-v"])], unread: nil).changes
        #expect(changed.first?.kind == .changed && !changed[0].details.joined().contains("abc123"))
        #expect(MCPWatch.compare(previous: stored(plain), current: [print("b"), print("new")], unread: nil).changes.map(\.kind) == [.added])
    }

    @Test func onlyAKeyThatWasSurelyThereIsTold() {
        for arguments in [["--subscription", "9a8b7c6d-1234-4abc-9def-0123456789ab"], ["--session", "work"], ["--signature", "v2"], ["Cookie: sid=***"], ["--password", "=***"], ["--password =***"],
                          ["docker", "--user", "node:node"], ["{\"key\":\"name\"}"], ["Authorization: Bearer <token>"], ["-c", "tool --secret-name a1B2c3D4e5F6g7H8i9J0k1L2"], ["--state", "a1B2c3D4e5F6g7H8i9J0k1L2"]] {
            let outcome = MCPWatch.compare(previous: stored(print("a", arguments: arguments, masking: nil)), current: [], unread: nil)
            #expect(outcome.exposed.isEmpty, "\(arguments)")
        }
        let doubtful = MCPWatch.compare(previous: stored(print("a", arguments: ["a1B2c3D4e5F6g7H8i9J0k1L2"], masking: nil)), current: [], unread: nil)
        #expect(doubtful.needsCleanup && doubtful.exposed.isEmpty)
        for (arguments, isSure) in [(["--user", "admin:hunter2"], false), (["user:hunter2@db.example:5432"], false), (["-c", "mysql -phunter2"], true), (["--header", "X-Api-Key: ab hunter2"], false), (["AccountName=a;AccountKey=abc1/=="], true)] {
            let outcome = MCPWatch.compare(previous: stored(print("a", arguments: arguments, masking: nil)), current: [], unread: nil)
            #expect(outcome.needsCleanup && outcome.exposed.map(\.isSure) == [isSure], "\(arguments)")
        }
        #expect(!MCPWatch.compare(previous: stored(print("a", masking: nil)), current: [], unread: nil).needsCleanup)
    }

    @Test func aNameThatIsAKeyIsNotWritten() {
        let key = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", now = print(key)
        let change = MCPWatch.compare(previous: [:], current: [now]).changes[0], alert = MCPWatch.alert(for: change, at: Fx.t0)
        #expect(!alert.message.contains(key) && !alert.entity.contains(key) && !alert.id.contains(key) && now.id.contains(key))
        #expect(print("secret-token-server").shownName == "secret-token-server")
    }

    @Test func aKeptFingerprintOfAnOlderVersionIsMaskedToo() throws {
        let clear = print("a", arguments: ["--token", "abc123def"], masking: nil)
        let file = MCPSettingsProblem(kind: .fileUnreadable, client: "Codex", file: "/f")
        let outcome = MCPWatch.compare(previous: stored(clear), current: [], problems: [file], unread: nil)
        #expect(outcome.stored.values.first?.arguments == ["--token", "***"] && outcome.exposed.count == 1)
        #expect(MCPWatch.compare(previous: outcome.stored, current: [print("a", arguments: ["--token", "***"])], unread: outcome.unread).changes.isEmpty)
    }

    @Test func whatIsSaidOfAProblemIsTranslated() {
        for kind in MCPSettingsProblem.Kind.allCases {
            let problem = MCPSettingsProblem(kind: kind, client: "Codex", file: "/f", name: "a")
            #expect(Localization.$taskLanguage.withValue("pl") { problem.text } != problem.text)
        }
        for isSure in [true, false] {
            let text = MCPWatch.exposureAlert(for: .init(server: print("a"), isSure: isSure), at: Fx.t0).message
            #expect(Localization.$taskLanguage.withValue("pl") { shown(text) } != text)
        }
        let text = MCPWatch.exposureAlert(for: .init(server: print("a"), isSure: true), at: Fx.t0).message
        #expect(Localization.$taskLanguage.withValue("pl") { shown(text) } != text)
    }
}
