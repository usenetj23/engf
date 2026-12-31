import CryptoKit
import ENGFRust
import Foundation

public struct ExecutableFingerprint: Sendable, Codable, Hashable {
    public var path: String
    public var signature: String
    public var sha256: String?
    public var size: UInt64
    public var modified: Double
    public var statusChanged: Double?
}

public struct MCPFingerprint: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var client: String
    public var file: String
    public var project: String?
    public var command: String
    public var arguments: [String]
    public var url: String
    public var environmentKeys: [String]
    public var executable: ExecutableFingerprint?
    public var hints: [MCPHint]?
    public var masking: Int?

    public var shownName: String { SecretRedactor.shown(name: name) }
}

public enum MCPWatch {
    public struct Change: Sendable, Hashable, Identifiable {
        public enum Kind: String, Sendable { case added, changed }
        public var kind: Kind
        public var server: MCPFingerprint
        public var details: [String]
        public var id: String { "\(kind.rawValue)|\(server.id)" }
    }

    public static let maximumHashedBytes: UInt64 = 256 * 1_048_576

    public static func fingerprint(of server: MCPServer, executable: ExecutableFingerprint?) -> MCPFingerprint {
        MCPFingerprint(id: server.id, name: server.name, client: server.client, file: server.file, project: server.project,
                       command: server.command, arguments: server.arguments, url: server.url,
                       environmentKeys: server.environmentKeys.sorted(), executable: executable, hints: server.hints,
                       masking: masking)
    }

    static let masking = 1

    public struct Exposure: Sendable {
        public var server: MCPFingerprint
        public var isSure: Bool
    }

    public struct Outcome: Sendable {
        public var changes: [Change] = []
        public var stored: [String: MCPFingerprint] = [:]
        public var unread: Set<String> = []
        public var needsCleanup = false
        public var exposed: [Exposure] = []
    }

    public static func compare(previous: [String: MCPFingerprint]?, current: [MCPFingerprint], problems: [MCPSettingsProblem] = [],
                               unread: Set<String>? = []) -> Outcome {
        var outcome = Outcome(stored: Dictionary(current.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first }))
        let unreadNow = Set(problems.filter { $0.kind != .tooManyServers }.map { $0.isAboutFile ? $0.file : $0.serverID })
        let isUpdate = previous != nil && unread == nil
        outcome.unread = previous == nil || isUpdate ? unreadNow : unreadNow.intersection(unread ?? [])
        guard let previous else { return outcome }

        var known = previous
        for (id, server) in previous where server.masking == nil {
            let masked = masked(server)
            if masked != server { outcome.needsCleanup = true }
            if let isSure = heldKey(server) { outcome.exposed.append(Exposure(server: server, isSure: isSure)) }
            known[id] = masked
        }
        outcome.exposed.sort { $0.server.id < $1.server.id }
        for now in current.sorted(by: { $0.id < $1.id }) {
            guard let before = known[now.id] else {
                let isNews = !(isUpdate && now.file.hasSuffix(".toml")) && unread?.isDisjoint(with: [now.id, now.file]) != false
                if isNews { outcome.changes.append(Change(kind: .added, server: now, details: description(of: now) + hints(of: now))) }
                continue
            }
            let details = differences(before.masking == nil ? asReadNow(before, now) : before, now)
            if !details.isEmpty { outcome.changes.append(Change(kind: .changed, server: now, details: details + hints(of: now))) }
        }
        let files = Set(problems.filter { $0.isAboutFile || $0.kind == .tooManyServers }.map(\.file)), entries = Set(problems.map(\.serverID))
        for (id, server) in known where outcome.stored[id] == nil && (files.contains(server.file) || entries.contains(id)) { outcome.stored[id] = server }
        return outcome
    }

    private static func heldKey(_ server: MCPFingerprint) -> Bool? {
        let lists = RuleWire.written { w in
            for list in [[server.command] + server.arguments, [server.url], server.environmentKeys] { w.list(list) { $0.text($1) } }
        }
        let held = lists.read { engf_mcp_held_key($0, $1) }
        return held == 0 ? nil : held == 2
    }

    private static func masked(_ server: MCPFingerprint) -> MCPFingerprint {
        var server = server
        let texts = SecretRedactor.redact([server.command] + server.arguments)
        server.command = texts[0]
        server.arguments = Array(texts.dropFirst())
        if !server.url.isEmpty { server.url = SecretRedactor.redactURL(server.url) }
        let names = SecretRedactor.redact(names: server.environmentKeys)
        if names != server.environmentKeys { server.environmentKeys = Set(names).sorted() }
        return server
    }

    private static func asReadNow(_ before: MCPFingerprint, _ now: MCPFingerprint) -> MCPFingerprint {
        func matches(_ old: [String], _ new: [String]) -> Bool {
            let lists = RuleWire.written { w in w.list(old) { $0.text($1) }; w.list(new) { $0.text($1) } }
            return lists.read { engf_mcp_matches_older($0, $1) }
        }
        var before = before
        let isTOML = now.file.hasSuffix(".toml")
        if matches([before.command], [now.command]) { before.command = now.command }
        if isTOML || before.arguments.isEmpty || matches(before.arguments, now.arguments) { before.arguments = now.arguments }
        if matches([before.url], [now.url]) { before.url = now.url }
        if isTOML { before.environmentKeys = now.environmentKeys }
        return before
    }

    private static func hints(of server: MCPFingerprint) -> [String] { (server.hints ?? []).map(\.text) }

    static func description(of server: MCPFingerprint) -> [String] {
        var lines = [server.url.isEmpty ? stored("Starts: \(([server.command] + server.arguments).joined(separator: " "))") : stored("Connects to: \(server.url)")]
        if let executable = server.executable { lines.append(stored("Program: \(executable.path), \(executable.signature)")) }
        if !server.environmentKeys.isEmpty { lines.append(stored("Environment names: \(server.environmentKeys.joined(separator: ", "))")) }
        return lines
    }

    static func differences(_ a: MCPFingerprint, _ b: MCPFingerprint) -> [String] {
        var lines: [String] = []
        if a.command != b.command { lines.append(stored("Command: \(a.command) became \(b.command)")) }
        if a.arguments != b.arguments { lines.append(stored("Arguments: \(a.arguments.joined(separator: " ")) became \(b.arguments.joined(separator: " "))")) }
        if a.url != b.url { lines.append(stored("Address: \(a.url) became \(b.url)")) }
        if a.environmentKeys != b.environmentKeys {
            let added = Set(b.environmentKeys).subtracting(a.environmentKeys).sorted(), removed = Set(a.environmentKeys).subtracting(b.environmentKeys).sorted()
            if !added.isEmpty { lines.append(stored("Environment names added: \(added.joined(separator: ", "))")) }
            if !removed.isEmpty { lines.append(stored("Environment names removed: \(removed.joined(separator: ", "))")) }
        }
        if let x = a.executable, let y = b.executable {
            if x.path != y.path { lines.append(stored("Program path: \(x.path) became \(y.path)")) }
            if x.signature != y.signature { lines.append(stored("Program signature: \(x.signature) became \(y.signature)")) }
            if x.sha256 != y.sha256 {
                lines.append(y.sha256.map { stored("Program contents changed (SHA-256 \(String($0.prefix(12))))") } ?? stored("Program contents changed (SHA-256 none)"))
            }
        }
        return lines
    }

    public static func alert(for change: Change, at date: Date) -> SecurityAlert {
        let server = change.server
        let what = change.kind == .added ? stored("MCP server added: \(server.shownName) for \(server.client).")
            : stored("MCP server changed: \(server.shownName) for \(server.client).")
        let message = "\(what) " + change.details.joined(separator: ". ")
        return SecurityAlert(kind: .mcpServer, severity: .warning, message: message,
                             entity: "\(server.shownName) (\(server.client))", appNames: [server.client], occurredAt: date)
    }

    public static func exposureAlert(for exposure: Exposure, at date: Date) -> SecurityAlert {
        let server = exposure.server
        let message = exposure.isSure ? stored("An older version of eNGF stored a key of the MCP server \(server.shownName) for \(server.client) in clear text. Change the key: it may still be in the audit log, on the syslog server, in exported files and in backups.")
            : stored("An older version of eNGF may have stored a key of the MCP server \(server.shownName) for \(server.client) in clear text. Check the settings of the server. If there is a key among its arguments or in its address, change it: it may still be in the audit log, on the syslog server, in exported files and in backups.")
        var alert = SecurityAlert(kind: .mcpServer, severity: .warning, message: message,
                             entity: "\(server.shownName) (\(server.client))", appNames: [server.client], occurredAt: date)
        alert.id += "|key"
        return alert
    }


    public static func resolve(command: String, searchPath: [String] = defaultSearchPath, home: String = NSHomeDirectory()) -> String? {
        guard !command.isEmpty else { return nil }
        let manager = FileManager.default
        let expanded = command.hasPrefix("~/") ? home + command.dropFirst(1) : command
        if expanded.contains("/") {
            return manager.isExecutableFile(atPath: expanded) ? URL(fileURLWithPath: expanded).resolvingSymlinksInPath().path : nil
        }
        for folder in searchPath where manager.isExecutableFile(atPath: folder + "/" + expanded) {
            return URL(fileURLWithPath: folder + "/" + expanded).resolvingSymlinksInPath().path
        }
        return nil
    }

    public static var defaultSearchPath: [String] {
        let home = NSHomeDirectory()
        return ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin",
                home + "/.local/bin", home + "/.bun/bin", home + "/.cargo/bin"]
    }

    private static let programs = CheckedPrograms()

    public static func executable(at path: String, previous: ExecutableFingerprint? = nil) -> ExecutableFingerprint? {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: path),
              let size = (attributes[.size] as? NSNumber)?.uint64Value else { return nil }
        let modified = (attributes[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        var info = stat()
        let statusChanged: Double? = stat(path, &info) == 0
            ? Double(info.st_ctimespec.tv_sec) + Double(info.st_ctimespec.tv_nsec) / 1e9 : nil
        let url = URL(fileURLWithPath: path)
        let signing = programs.signing(of: path) { AppIdentityResolver.codeSigning(for: url, fallback: url) }
        let signature: String
        var needsHash = false
        switch signing.kind {
        case .appleSystem: signature = "Apple"
        case .developerID: signature = signing.teamID.map { "Developer ID \($0)" } ?? stored("Developer ID unknown team")
        case .adHoc: signature = stored("ad hoc"); needsHash = true
        case .unsigned: signature = stored("unsigned"); needsHash = true
        }
        var digest: String?
        if needsHash {
            if let previous, previous.path == path, previous.size == size, previous.modified == modified, previous.signature == signature,
               let statusChanged, previous.statusChanged == statusChanged {
                digest = previous.sha256
            } else if size <= maximumHashedBytes, let data = try? Data(contentsOf: url, options: .mappedIfSafe) {
                digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            }
        }
        return ExecutableFingerprint(path: path, signature: signature, sha256: digest, size: size, modified: modified,
                                     statusChanged: statusChanged)
    }

    public static func fingerprints(of servers: [MCPServer], previous: [String: MCPFingerprint]?) -> [MCPFingerprint] {
        servers.map { server in
            guard !server.isRemote, let path = resolve(command: server.command) else { return fingerprint(of: server, executable: nil) }
            return fingerprint(of: server, executable: executable(at: path, previous: previous?[server.id]?.executable))
        }
    }
}

extension MCPWatch {
    private static let runners: Set<String> = ["node", "npx", "python", "python3", "uv", "uvx", "docker", "bun", "deno", "sh", "bash", "env", "pnpm", "yarn"]

    static func markers(of server: MCPServer) -> [String] {
        guard !server.isRemote, !server.command.isEmpty else { return [] }
        var words: [String] = []
        let program = (server.command as NSString).lastPathComponent
        if !runners.contains(program) { words.append(server.command.contains("/") ? server.command : program) }
        for argument in server.arguments where !argument.hasPrefix("-") && !argument.contains("***") && argument.count > 3 {
            let lower = argument.lowercased()
            if lower.contains("mcp") || lower.contains("modelcontextprotocol") || argument.hasPrefix("@") || [".js", ".mjs", ".cjs", ".ts", ".py"].contains(where: lower.hasSuffix) { words.append(argument) }
        }
        return words
    }

    public static func isProcess(of server: MCPServer, app: AppIdentity, resolved: String?) -> Bool {
        if let resolved, !runners.contains((resolved as NSString).lastPathComponent), app.path == resolved { return true }
        let paths = [app.path, app.script?.path ?? ""]
        return markers(of: server).contains { marker in paths.contains { !$0.isEmpty && $0.contains(marker) } }
    }
}
