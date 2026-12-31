import ENGFRust
import Foundation

public struct MCPServer: Sendable, Hashable, Identifiable {
    public var name: String
    public var client: String
    public var command: String
    public var arguments: [String]
    public var url: String
    public var environmentKeys: [String]
    public var file: String
    public var project: String?
    public var disabled = false
    public var hints: [MCPHint] = []

    public init(name: String, client: String, command: String, arguments: [String], url: String, environmentKeys: [String],
                file: String, project: String? = nil, disabled: Bool = false) {
        self.name = name; self.client = client; self.command = command; self.arguments = arguments; self.url = url
        self.environmentKeys = environmentKeys; self.file = file; self.project = project; self.disabled = disabled
    }

    public var shownName: String { SecretRedactor.shown(name: name) }
    public var isRemote: Bool { !url.isEmpty }
    public var host: String? { URLComponents(string: url)?.host }
    public var isLocalURL: Bool { host.map { $0 == "localhost" || IPAddress($0)?.isLoopback == true } ?? false }
    public var launch: String { isRemote ? url : ([command] + arguments).joined(separator: " ") }
    public var id: String { Self.id(client: client, project: project, name: name, file: file) }
    static func id(client: String, project: String?, name: String, file: String) -> String { "\(client)|\(project ?? "")|\(name)|\(file)" }

    var marker: String {
        let word = arguments.last { !$0.hasPrefix("-") && $0.count > 3 && !$0.contains("***") }
        return word ?? (command as NSString).lastPathComponent
    }

    public func isRunning(in commands: [String]) -> Bool { isRunning(in: TextList(commands, text: \.self)) }

    public func isRunning(in commands: TextList) -> Bool {
        guard !isRemote, !command.isEmpty else { return false }
        let marker = marker
        guard !["node", "npx", "python", "python3", "uv", "uvx", "docker", "bun", "deno", "sh", "bash"].contains(marker) else { return false }
        return !commands.select(marker).isEmpty
    }
}

public struct MCPSettingsProblem: Sendable, Hashable, Identifiable {
    public enum Kind: UInt8, Sendable, CaseIterable { case fileUnreadable, fileTooLarge, tooManyServers, entryUnreadable, entryTooLarge }

    public var kind: Kind
    public var client: String
    public var file: String
    public var name = ""
    public var project: String?

    public init(kind: Kind, client: String, file: String, name: String = "", project: String? = nil) {
        self.kind = kind; self.client = client; self.file = file; self.name = name; self.project = project
    }

    public var id: String { "\(kind.rawValue)|\(serverID)" }
    var isAboutFile: Bool { kind == .fileUnreadable || kind == .fileTooLarge }
    var serverID: String { MCPServer.id(client: client, project: project, name: name, file: file) }

    public var text: String {
        switch kind {
        case .fileUnreadable: tr("The settings file of \(client) cannot be read: \(file)")
        case .fileTooLarge: tr("The settings file of \(client) is too large to be read: \(file)")
        case .tooManyServers: tr("The settings file of \(client) has too many servers, only the first ones are shown: \(file)")
        case .entryUnreadable: tr("The entry \(name) of \(client) cannot be read: \(file)")
        case .entryTooLarge: tr("The entry \(name) of \(client) is too large to be read: \(file)")
        }
    }
}

public struct MCPReading: Sendable, Equatable {
    public var servers: [MCPServer] = []
    public var problems: [MCPSettingsProblem] = []

    public init(servers: [MCPServer] = [], problems: [MCPSettingsProblem] = []) { self.servers = servers; self.problems = problems }
}

public enum MCPConfig {
    static let maximumBytes = 8 * 1_048_576

    public static let locations: [(client: String, path: String)] = [
        ("Claude Code", ".claude.json"),
        ("Claude Code", ".claude/settings.json"),
        ("Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
        ("Cursor", ".cursor/mcp.json"),
        ("VS Code", "Library/Application Support/Code/User/mcp.json"),
        ("Windsurf", ".codeium/windsurf/mcp_config.json"),
        ("Codex", ".codex/config.toml"),
        ("Gemini CLI", ".gemini/settings.json"),
        ("Zed", ".config/zed/settings.json"),
        ("LM Studio", ".lmstudio/mcp.json"),
    ]

    public static func load(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> MCPReading {
        var all = MCPReading()
        for location in locations {
            let path = home.appendingPathComponent(location.path).path
            let found: MCPReading
            switch contents(path) {
            case nil: continue
            case .failure: found = MCPReading(problems: [MCPSettingsProblem(kind: .fileUnreadable, client: location.client, file: path)])
            case .success(let data): found = read(data, isTOML: path.hasSuffix(".toml"), client: location.client, file: path)
            }
            all.servers += found.servers
            all.problems += found.problems
        }
        return all
    }

    private struct Unreadable: Error {}

    private static func contents(_ path: String) -> Result<Data, Unreadable>? {
        let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return errno == ENOENT || errno == ENOTDIR ? nil : .failure(Unreadable()) }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              let data = try? file.read(upToCount: maximumBytes + 1) ?? Data() else { return .failure(Unreadable()) }
        return .success(data)
    }

    static func read(_ data: Data, isTOML: Bool, client: String, file: String) -> MCPReading {
        let bytes = data.withUnsafeBytes { given in
            WireReader.filled(room: 65536) { engf_mcp_settings(given.bindMemory(to: UInt8.self).baseAddress, given.count, isTOML, $0, $1) }
        }
        var reader = WireReader(bytes)
        let servers = reader.list { r -> MCPServer? in
            guard let name = r.text(), let project = r.optionalText(), let command = r.text(), let arguments = r.list({ $0.text() }),
                  let url = r.text(), let environment = r.list({ $0.text() }), let isDisabled = r.flag(), let hints = r.list(MCPHint.init) else { return nil }
            var server = MCPServer(name: name, client: client, command: command, arguments: arguments, url: url, environmentKeys: environment,
                                   file: file, project: project, disabled: isDisabled)
            server.hints = hints
            return server
        }
        let problems = reader.list { r -> MCPSettingsProblem? in
            guard let kind = r.number(UInt8.self).flatMap(MCPSettingsProblem.Kind.init), let name = r.text(), let project = r.optionalText() else { return nil }
            return MCPSettingsProblem(kind: kind, client: client, file: file, name: name, project: project)
        }
        guard let servers, let problems, reader.isAtEnd else {
            return MCPReading(problems: [MCPSettingsProblem(kind: .fileUnreadable, client: client, file: file)])
        }
        return MCPReading(servers: servers, problems: problems)
    }
}
