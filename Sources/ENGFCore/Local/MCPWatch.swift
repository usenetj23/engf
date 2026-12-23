import Foundation
import CryptoKit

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
                       environmentKeys: server.environmentKeys.sorted(), executable: executable)
    }

    public static func compare(previous: [String: MCPFingerprint]?, current: [MCPFingerprint]) -> (changes: [Change], stored: [String: MCPFingerprint]) {
        let stored = Dictionary(current.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        guard let previous else { return ([], stored) }
        var changes: [Change] = []
        for now in current.sorted(by: { $0.id < $1.id }) {
            guard let before = previous[now.id] else {
                changes.append(Change(kind: .added, server: now, details: description(of: now)))
                continue
            }
            let details = differences(before, now)
            if !details.isEmpty { changes.append(Change(kind: .changed, server: now, details: details)) }
        }
        return (changes, stored)
    }

    static func description(of server: MCPFingerprint) -> [String] {
        var lines = [server.url.isEmpty ? "Starts: \(([server.command] + server.arguments).joined(separator: " "))" : "Connects to: \(server.url)"]
        if let executable = server.executable { lines.append("Program: \(executable.path), \(executable.signature)") }
        if !server.environmentKeys.isEmpty { lines.append("Environment names: \(server.environmentKeys.joined(separator: ", "))") }
        return lines
    }

    static func differences(_ a: MCPFingerprint, _ b: MCPFingerprint) -> [String] {
        var lines: [String] = []
        if a.command != b.command { lines.append("Command: \(a.command) became \(b.command)") }
        if a.arguments != b.arguments { lines.append("Arguments: \(a.arguments.joined(separator: " ")) became \(b.arguments.joined(separator: " "))") }
        if a.url != b.url { lines.append("Address: \(a.url) became \(b.url)") }
        if a.environmentKeys != b.environmentKeys {
            let added = Set(b.environmentKeys).subtracting(a.environmentKeys).sorted(), removed = Set(a.environmentKeys).subtracting(b.environmentKeys).sorted()
            if !added.isEmpty { lines.append("Environment names added: \(added.joined(separator: ", "))") }
            if !removed.isEmpty { lines.append("Environment names removed: \(removed.joined(separator: ", "))") }
        }
        if let x = a.executable, let y = b.executable {
            if x.path != y.path { lines.append("Program path: \(x.path) became \(y.path)") }
            if x.signature != y.signature { lines.append("Program signature: \(x.signature) became \(y.signature)") }
            if x.sha256 != y.sha256 { lines.append("Program contents changed (SHA-256 \(y.sha256.map { String($0.prefix(12)) } ?? "none"))") }
        }
        return lines
    }

    public static func alert(for change: Change, at date: Date) -> SecurityAlert {
        let server = change.server
        let title = change.kind == .added ? "MCP server added" : "MCP server changed"
        let message = "\(title): \(server.name) for \(server.client). " + change.details.joined(separator: ". ")
        return SecurityAlert(kind: .mcpServer, severity: .warning, message: message,
                             entity: "\(server.name) (\(server.client))", appNames: [server.client], occurredAt: date)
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
        let own = (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map(String.init)
        var seen = Set<String>()
        return (own + ["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin", home + "/.local/bin", home + "/.bun/bin", home + "/.cargo/bin", "/usr/bin", "/bin"])
            .filter { seen.insert($0).inserted }
    }

    public static func executable(at path: String, previous: ExecutableFingerprint? = nil) -> ExecutableFingerprint? {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: path),
              let size = (attributes[.size] as? NSNumber)?.uint64Value else { return nil }
        let modified = (attributes[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        var info = stat()
        let statusChanged: Double? = stat(path, &info) == 0
            ? Double(info.st_ctimespec.tv_sec) + Double(info.st_ctimespec.tv_nsec) / 1e9 : nil
        let url = URL(fileURLWithPath: path)
        let signing = AppIdentityResolver.codeSigning(for: url, fallback: url)
        let signature: String
        var needsHash = false
        switch signing.kind {
        case .appleSystem: signature = "Apple"
        case .developerID: signature = "Developer ID \(signing.teamID ?? "unknown team")"
        case .adHoc: signature = "ad hoc"; needsHash = true
        case .unsigned: signature = "unsigned"; needsHash = true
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
