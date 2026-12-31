import Foundation

public struct AIInventory: Sendable, Codable, Equatable {
    public static let schemaVersion = 1

    public var schemaVersion = AIInventory.schemaVersion
    public var generatedAt: Date
    public var agents: [Agent]
    public var mcpServers: [Server]

    public struct Agent: Sendable, Codable, Equatable {
        public var name: String
        public var path: String?
        public var version: String?
        public var signature: Signature?
        public var mcpServers: [String]
        public var providers: [Provider]
        public var rules: [RuleLine]
    }

    public struct Signature: Sendable, Codable, Equatable {
        public var kind: String
        public var teamID: String?
        public var identifier: String?
    }

    public struct Provider: Sendable, Codable, Equatable {
        public var name: String
        public var id: String
        public var lastSeen: Date
        public var bytesSent: UInt64
        public var bytesReceived: UInt64
        public var connections: Int
    }

    public struct RuleLine: Sendable, Codable, Equatable {
        public var sentence: String
        public var action: String
        public var group: String
        public var enabled: Bool

        public init(sentence: String, action: String, group: String, enabled: Bool) {
            self.sentence = sentence; self.action = action; self.group = group; self.enabled = enabled
        }
    }

    public struct Server: Sendable, Codable, Equatable {
        public var id: String
        public var name: String
        public var client: String
        public var project: String?
        public var file: String
        public var type: String
        public var command: String?
        public var arguments: [String]
        public var url: String?
        public var environmentNames: [String]
        public var disabled: Bool
        public var executable: Executable?
    }

    public struct Executable: Sendable, Codable, Equatable {
        public var path: String
        public var signature: String
        public var sha256: String?
    }

    public static func build(servers: [MCPServer], fingerprints: [String: MCPFingerprint], connections: some Sequence<Connection>,
                             rules: (AppIdentity) -> [RuleLine], now: Date) -> AIInventory {
        let entries = servers.map { server -> Server in
            let program = fingerprints[server.id]?.executable
            let name = server.shownName
            return Server(id: name == server.name ? server.id : server.id.replacingOccurrences(of: server.name, with: name), name: name, client: server.client, project: server.project, file: server.file,
                          type: server.isRemote ? "remote" : "program", command: server.isRemote ? nil : server.command,
                          arguments: server.arguments, url: server.isRemote ? server.url : nil,
                          environmentNames: server.environmentKeys.sorted(), disabled: server.disabled,
                          executable: program.map { Executable(path: $0.path, signature: $0.signature, sha256: $0.sha256) })
        }.sorted { $0.id < $1.id }

        var seen: [String: AppIdentity] = [:], newest: [String: Date] = [:]
        var contacts: [String: [String: Provider]] = [:]
        for c in connections {
            guard let known = KnownAgent.match(name: c.app.name, path: c.app.path) else { continue }
            if (newest[known.name] ?? .distantPast) <= c.lastSeen { seen[known.name] = c.app; newest[known.name] = c.lastSeen }
            guard c.direction == .outgoing, let key = AIWatch.matchKey(host: c.endpoint.host), let row = AIWatch.byKey[key] else { continue }
            var provider = contacts[known.name]?[key] ?? Provider(name: row.provider, id: key, lastSeen: .distantPast, bytesSent: 0, bytesReceived: 0, connections: 0)
            provider.lastSeen = max(provider.lastSeen, c.lastSeen)
            provider.bytesSent += c.bytesSent
            provider.bytesReceived += c.bytesReceived
            provider.connections += c.connectionCount
            contacts[known.name, default: [:]][key] = provider
        }
        let clientNames = Set(servers.map(\.client))
        var agents: [Agent] = []
        for name in Set(seen.keys).union(clientNames).sorted() {
            let app = seen[name]
            agents.append(Agent(
                name: name, path: app?.path.isEmpty == false ? app?.path : nil, version: app.flatMap { version(of: $0.path) },
                signature: app.map { Signature(kind: kind($0.signing.kind), teamID: $0.signing.teamID, identifier: $0.signing.identifier) },
                mcpServers: entries.filter { $0.client == name }.map(\.id),
                providers: (contacts[name] ?? [:]).values.sorted { ($0.lastSeen, $0.id) > ($1.lastSeen, $1.id) },
                rules: app.map(rules) ?? []))
        }
        return AIInventory(generatedAt: now, agents: agents, mcpServers: entries)
    }

    static func kind(_ kind: CodeSigning.Kind) -> String {
        switch kind {
        case .appleSystem: "apple"
        case .developerID: "developer-id"
        case .adHoc: "ad-hoc"
        case .unsigned: "unsigned"
        }
    }

    static func version(of path: String) -> String? {
        let parts = path.split(separator: "/").map(String.init)
        if let index = parts.lastIndex(where: { $0.hasSuffix(".app") }) {
            let bundle = "/" + parts[...index].joined(separator: "/")
            let info = NSDictionary(contentsOfFile: bundle + "/Contents/Info.plist")
            return (info?["CFBundleShortVersionString"] as? String) ?? (info?["CFBundleVersion"] as? String)
        }
        return parts.reversed().first { $0.wholeMatch(of: #/v?\d+(\.\d+)+([-+][0-9A-Za-z.]+)?/#) != nil }
    }

    public func json() -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        return (try? encoder.encode(self)) ?? Data("{}".utf8)
    }
}
