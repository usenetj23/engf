import Foundation

public struct AgentService: Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var hosts: [String]
    public var isDefault: Bool

    init(_ id: String, _ name: String, _ hosts: [String], isDefault: Bool = false) {
        self.id = id; self.name = name; self.hosts = hosts; self.isDefault = isDefault
    }
}

public enum AgentServiceCatalog {
    public static let all: [AgentService] = [
        .init("anthropic-api", "Anthropic API", ["api.anthropic.com"], isDefault: true),
        .init("claude-signin", "Claude sign-in", ["claude.ai", "platform.claude.com"]),
        .init("openai-api", "OpenAI API", ["api.openai.com"]),
        .init("gemini-api", "Google Gemini API", ["generativelanguage.googleapis.com"]),
        .init("mistral-api", "Mistral API", ["api.mistral.ai"]),
        .init("github", "GitHub", ["github.com", "api.github.com", "codeload.github.com", "objects.githubusercontent.com",
                                    "raw.githubusercontent.com"]),
        .init("npm", "npm", ["registry.npmjs.org", "registry.yarnpkg.com"]),
        .init("pypi", "PyPI", ["pypi.org", "files.pythonhosted.org"]),
        .init("crates", "crates.io", ["crates.io", "index.crates.io", "static.crates.io"]),
        .init("homebrew", "Homebrew", ["formulae.brew.sh", "ghcr.io"]),
        .init("go", "Go modules", ["proxy.golang.org", "sum.golang.org"]),
        .init("docker-hub", "Docker Hub", ["registry-1.docker.io", "auth.docker.io", "production.cloudfront.docker.com"]),
    ]

    public static func service(_ id: String) -> AgentService? { all.first { $0.id == id } }
}

public struct ObservedDomain: Sendable, Hashable, Identifiable {
    public var domain: String
    public var hosts: Set<String>
    public var connections: Int
    public var lastSeen: Date
    public var wasAllowed: Bool
    public var id: String { domain }
}

public enum ProfileTemplate: String, Sendable, CaseIterable, Identifiable {
    case aiAgent
    case packageManagers

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .aiAgent: tr("AI Agent")
        case .packageManagers: tr("Package Managers")
        }
    }

    public var defaultServices: Set<String> {
        switch self {
        case .aiAgent: Set(AgentServiceCatalog.all.filter(\.isDefault).map(\.id))
        case .packageManagers: Self.registryServices
        }
    }

    public static let registryServices: Set<String> = ["npm", "pypi", "crates", "homebrew", "go"]

    public var notes: String {
        switch self {
        case .aiAgent: stored("AI agent profile")
        case .packageManagers: stored("Package managers profile")
        }
    }

    public var symbolName: String {
        switch self {
        case .aiAgent: "terminal"
        case .packageManagers: "shippingbox"
        }
    }

    public static let packageManagerNames = ["cargo", "go", "uv", "bun", "deno", "node", "python3", "ruby"]

    public static func hoodExecutable(home: String) -> String? {
        let links = "\(home)/\(PackageRegistryDirect.hoodLinks)"
        let names = (try? FileManager.default.contentsOfDirectory(atPath: links)) ?? []
        return names.sorted().lazy.map { URL(fileURLWithPath: "\(links)/\($0)").resolvingSymlinksInPath().path }
            .first { HoodName.matches($0) && FileManager.default.isExecutableFile(atPath: $0) }
    }

    public static func packageManagerFolders(home: String) -> [String] {
        ["/opt/homebrew/bin", "/usr/local/bin", "\(home)/.cargo/bin", "\(home)/.local/bin", "\(home)/.bun/bin", "\(home)/.deno/bin"]
    }
}

public enum AgentProfile {
    public static func servers(services: [AgentService], extraHosts: [String] = [], domains: [String] = []) -> [ServerMatcher] {
        var seen = Set<String>()
        var out: [ServerMatcher] = []
        for host in (services.flatMap(\.hosts) + extraHosts).map(DomainName.normalize) where DomainName.isValid(host) && seen.insert(host).inserted {
            out.append(.host(host))
        }
        for domain in domains.map(DomainName.normalize) where DomainName.isValid(domain) && seen.insert(domain).inserted {
            out.append(.domain(domain))
        }
        return out
    }

    public static func rules(agents: [AppRef], servers: [ServerMatcher], groupID: UUID, createdAt: Date,
                             notes: String? = nil) -> [Rule] {
        var out: [Rule] = []
        let notes = notes ?? stored("AI agent profile")
        func make(_ name: String, _ action: RuleAction, app: AppMatcher, via: AppRef?, server: ServerMatcher) {
            var condition = RuleCondition(app: app, server: server, port: .any, transport: .any, direction: .outgoing, via: via)
            condition.viaAnyDepth = via == nil ? nil : true
            var rule = Rule(name: name, notes: notes, action: action, condition: condition,
                            createdAt: createdAt, groupID: groupID)
            rule.sortOrder = out.count
            out.append(rule)
        }
        let loopback = [CIDR("127.0.0.0/8"), CIDR("::1")].compactMap { $0 }.map(ServerMatcher.cidr)
        for agent in agents {
            let who = agent.name
            for server in servers + loopback {
                let label = describe(server)
                make(stored("\(who): allow \(label)"), .allow, app: .app(agent), via: nil, server: server)
                make(stored("\(who) and what it starts: allow \(label)"), .allow, app: .any, via: agent, server: server)
            }
            make(stored("\(who): deny everything else"), .deny, app: .app(agent), via: nil, server: .any)
            make(stored("\(who) and what it starts: deny everything else"), .deny, app: .any, via: agent, server: .any)
        }
        return out
    }

    private static func describe(_ server: ServerMatcher) -> String {
        switch server {
        case .host(let h): h
        case .domain(let d): d
        case .cidr(let c): c.description
        case .network(let scope): scope.title
        default: "server"
        }
    }

    public static func isEntry(_ entry: LogEntry, of agent: AppRef) -> Bool {
        if let path = agent.path, !path.isEmpty, entry.path == path || entry.startedBy == path { return true }
        if let bundleID = agent.bundleID, !bundleID.isEmpty, entry.bundleID == bundleID { return true }
        return false
    }

    public static func observed(_ entries: [LogEntry], agents: [AppRef]) -> [ObservedDomain] {
        var byDomain: [String: ObservedDomain] = [:]
        for entry in entries where entry.direction == .outgoing && agents.contains(where: { isEntry(entry, of: $0) }) {
            let host = DomainName.normalize(entry.host)
            guard !host.isEmpty, IPAddress(host) == nil, DomainName.isValid(host) else { continue }
            let domain = DomainName.baseDomain(of: host)
            var item = byDomain[domain] ?? ObservedDomain(domain: domain, hosts: [], connections: 0, lastSeen: .distantPast, wasAllowed: false)
            item.hosts.insert(host)
            item.connections += 1
            item.lastSeen = max(item.lastSeen, entry.at)
            if entry.action == .allow { item.wasAllowed = true }
            byDomain[domain] = item
        }
        return byDomain.values.sorted { ($0.connections, $1.domain) > ($1.connections, $0.domain) }
    }
}
