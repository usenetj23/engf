import Foundation

public struct KnownAgent: Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var aliases: [String]
    public var providerIDs: [String]

    public static let all: [KnownAgent] = [
        .init(id: "claude-code", name: "Claude Code", aliases: ["claude", "claude-code"], providerIDs: ["anthropic"]),
        .init(id: "codex", name: "Codex", aliases: ["codex"], providerIDs: ["openai"]),
        .init(id: "cursor", name: "Cursor", aliases: ["cursor"], providerIDs: ["cursor"]),
        .init(id: "gemini-cli", name: "Gemini CLI", aliases: ["gemini"], providerIDs: ["google_ai"]),
        .init(id: "copilot-cli", name: "Copilot CLI", aliases: ["copilot"], providerIDs: ["copilot"]),
        .init(id: "opencode", name: "OpenCode", aliases: ["opencode"], providerIDs: []),
        .init(id: "aider", name: "Aider", aliases: ["aider"], providerIDs: []),
        .init(id: "windsurf", name: "Windsurf", aliases: ["windsurf"], providerIDs: ["windsurf"]),
    ]

    public static func match(name: String, path: String?) -> KnownAgent? {
        var words = [name.lowercased()]
        if let path { words += path.lowercased().split(separator: "/").map(String.init) }
        words = words.map { $0.hasSuffix(".app") ? String($0.dropLast(4)) : $0 }
        return all.first { agent in agent.aliases.contains { words.contains($0) } }
    }

    public var providerDomains: [String] {
        providerIDs.compactMap { AIWatch.byKey[$0] }.flatMap(\.domains)
    }
}

public enum AgentContainment {
    public struct Plan: Sendable, Equatable {
        public var rules: [Rule]
        public var sentences: [String]
        public var keptBlocked: [String]
    }

    public static func groupName(for agent: AppRef) -> String { "Contained: \(agent.name)" }

    public static func plan(agent: AppRef, providerDomains: [String], domains: [String], extraHosts: [String] = [],
                            localNetwork: Bool, groupID: UUID, createdAt: Date,
                            isBlockedNow: (ServerMatcher) -> Bool = { _ in false }) -> Plan {
        let asked = AgentProfile.servers(services: [], extraHosts: extraHosts, domains: providerDomains + domains)
        var servers: [ServerMatcher] = [], kept: [String] = []
        for server in asked {
            if isBlockedNow(server) { kept.append(label(server)) } else { servers.append(server) }
        }
        if localNetwork { servers.append(.network(.localNetwork)) }
        let rules = AgentProfile.rules(agents: [agent], servers: servers, groupID: groupID, createdAt: createdAt, notes: "Contain agent")
        let who = "\(agent.name) and every program it starts"
        var sentences = servers.map { "\($0 == .network(.localNetwork) ? "\(who) may connect to the local network." : "\(who) may connect to \(label($0)).")" }
        sentences.append("\(who) may connect to this Mac itself.")
        sentences.append("Everything else from \(who) is denied.")
        return Plan(rules: rules, sentences: sentences, keptBlocked: kept)
    }

    private static func label(_ server: ServerMatcher) -> String {
        switch server {
        case .host(let h): h
        case .domain(let d): d.hasPrefix("*.") ? d : "\(d) and its subdomains"
        default: "server"
        }
    }
}
