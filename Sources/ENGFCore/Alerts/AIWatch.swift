import Foundation


public struct AIContact: Sendable, Codable, Hashable {
    public let id: String
    public let provider: String
    public let domains: [String]
    public let isWiretapEntry: Bool
    public let addedByENGF: [String]

    public init(id: String, provider: String, isWiretapEntry: Bool, domains: [String], addedByENGF: [String] = []) {
        self.id = id; self.provider = provider; self.domains = domains
        self.isWiretapEntry = isWiretapEntry; self.addedByENGF = addedByENGF
    }
}

public enum AIWatch {
    public static let registry: [AIContact] = [
        AIContact(id: "openai", provider: "OpenAI", isWiretapEntry: true,
                  domains: ["api.openai.com", "chatgpt.com", "openai.com", "oaiusercontent.com"]),
        AIContact(id: "anthropic", provider: "Anthropic", isWiretapEntry: true,
                  domains: ["api.anthropic.com", "claude.ai", "anthropic.com"]),
        AIContact(id: "google_ai", provider: "Google AI", isWiretapEntry: true,
                  domains: ["generativelanguage.googleapis.com", "aiplatform.googleapis.com",
                            "gemini.google.com", "aistudio.google.com"],
                  addedByENGF: ["aistudio.google.com"]),
        AIContact(id: "mistral", provider: "Mistral", isWiretapEntry: true,
                  domains: ["api.mistral.ai", "mistral.ai"]),
        AIContact(id: "xai", provider: "xAI", isWiretapEntry: true,
                  domains: ["api.x.ai", "x.ai", "grok.com"], addedByENGF: ["x.ai", "grok.com"]),
        AIContact(id: "deepseek", provider: "DeepSeek", isWiretapEntry: true,
                  domains: ["api.deepseek.com", "deepseek.com"]),
        AIContact(id: "cohere", provider: "Cohere", isWiretapEntry: true,
                  domains: ["api.cohere.com", "cohere.ai"]),
        AIContact(id: "groq", provider: "Groq", isWiretapEntry: true, domains: ["api.groq.com"]),
        AIContact(id: "together", provider: "Together", isWiretapEntry: true,
                  domains: ["api.together.xyz", "together.ai"]),
        AIContact(id: "fireworks", provider: "Fireworks", isWiretapEntry: true,
                  domains: ["api.fireworks.ai", "fireworks.ai"]),
        AIContact(id: "replicate", provider: "Replicate", isWiretapEntry: true,
                  domains: ["api.replicate.com", "replicate.com"]),
        AIContact(id: "huggingface", provider: "Hugging Face", isWiretapEntry: true,
                  domains: ["huggingface.co", "api-inference.huggingface.co", "hf.co"]),
        AIContact(id: "perplexity", provider: "Perplexity", isWiretapEntry: true,
                  domains: ["api.perplexity.ai", "perplexity.ai"]),
        AIContact(id: "copilot", provider: "Microsoft Copilot", isWiretapEntry: true,
                  domains: ["copilot.microsoft.com", "api.githubcopilot.com", "copilot-proxy.githubusercontent.com"]),
        AIContact(id: "cursor", provider: "Cursor", isWiretapEntry: true,
                  domains: ["api2.cursor.sh", "api3.cursor.sh", "cursor.sh", "repo42.cursor.sh"]),
        AIContact(id: "stability", provider: "Stability AI", isWiretapEntry: true,
                  domains: ["api.stability.ai", "stability.ai"]),
        AIContact(id: "elevenlabs", provider: "ElevenLabs", isWiretapEntry: true,
                  domains: ["api.elevenlabs.io", "elevenlabs.io"]),
        AIContact(id: "openrouter", provider: "OpenRouter", isWiretapEntry: true, domains: ["openrouter.ai"]),
        AIContact(id: "bedrock", provider: "AWS Bedrock", isWiretapEntry: true,
                  domains: ["bedrock-runtime.amazonaws.com"]),
        AIContact(id: "azure_openai", provider: "Azure OpenAI", isWiretapEntry: true, domains: ["openai.azure.com"]),
        AIContact(id: "cognition", provider: "Cognition", isWiretapEntry: true, domains: ["devin.ai", "api.devin.ai"]),

        AIContact(id: "ollama", provider: "Ollama", isWiretapEntry: false, domains: ["ollama.com"]),
        AIContact(id: "windsurf", provider: "Windsurf", isWiretapEntry: false, domains: ["windsurf.com", "codeium.com"]),
        AIContact(id: "replit", provider: "Replit", isWiretapEntry: false, domains: ["replit.com", "replit.dev"]),
        AIContact(id: "lovable", provider: "Lovable", isWiretapEntry: false, domains: ["lovable.dev"]),
        AIContact(id: "bolt", provider: "Bolt", isWiretapEntry: false, domains: ["bolt.new"]),
        AIContact(id: "character_ai", provider: "Character.AI", isWiretapEntry: false, domains: ["character.ai"]),
        AIContact(id: "poe", provider: "Poe", isWiretapEntry: false, domains: ["poe.com"]),
        AIContact(id: "manus", provider: "Manus", isWiretapEntry: false, domains: ["manus.im", "manus.ai"]),
    ]

    public static let knownAIClients: Set<String> = [
        "cursor", "code", "code - insiders", "windsurf", "zed", "copilot",
        "claude", "claude-code", "aider", "continue", "cody", "tabnine",
        "devin", "codeium", "supermaven", "kiro", "trae", "void",
    ]

    public static let mcpHints: [String] = [
        "mcp-server", "mcp_server", "-mcp", "mcp@", "modelcontextprotocol", "/mcp/", "\\mcp\\",
    ]

    static let byKey: [String: AIContact] = Dictionary(uniqueKeysWithValues: registry.map { ($0.id, $0) })

    static let byRegistrableDomain: [String: String] = {
        var index: [String: String] = [:]
        for entry in registry {
            for domain in entry.domains {
                let registrable = DomainName.baseDomain(of: domain)
                if index[registrable] == nil { index[registrable] = entry.id }
            }
        }
        return index
    }()


    public static func matchKey(host: String?) -> String? {
        guard let host, !host.isEmpty else { return nil }
        let h = DomainName.normalize(host)
        guard !h.isEmpty, IPAddress(h) == nil else { return nil }

        for entry in registry where entry.domains.contains(where: { DomainName.matches(host: h, domain: $0) }) {
            return entry.id
        }
        let registrable = DomainName.baseDomain(of: h)
        return registrable == h ? nil : byRegistrableDomain[registrable]
    }

    public static func match(host: String?) -> String? {
        matchKey(host: host).flatMap { byKey[$0]?.provider }
    }

    public static func match(connection: Connection) -> String? {
        match(host: connection.endpoint.host)
    }

    public static func looksLikeMCPServer(processName: String, path: String? = nil) -> Bool {
        let haystack = "\(processName) \(path ?? "")".lowercased()
        return mcpHints.contains { haystack.contains($0) }
    }

    public static func isExpectedAIClient(_ processName: String) -> Bool {
        let proc = processName.lowercased()
        return knownAIClients.contains(proc) || knownAIClients.contains { proc.hasPrefix($0) }
    }


    public typealias MatrixRow = (process: String, provider: String, bytesOut: UInt64, bytesIn: UInt64, contacts: Int)

    public static func perProcessMatrix(connections: [Connection]) -> [MatrixRow] {
        struct Acc { var out: UInt64 = 0; var inb: UInt64 = 0; var contacts = 0 }
        var rows: [String: [String: Acc]] = [:]
        for c in connections where c.direction == .outgoing {
            guard let provider = match(host: c.endpoint.host) else { continue }
            var acc = rows[c.app.name, default: [:]][provider, default: Acc()]
            acc.out += c.bytesSent
            acc.inb += c.bytesReceived
            acc.contacts += 1
            rows[c.app.name, default: [:]][provider] = acc
        }
        var out: [MatrixRow] = []
        for (process, byProvider) in rows {
            for (provider, acc) in byProvider {
                out.append((process, provider, acc.out, acc.inb, acc.contacts))
            }
        }
        return out.sorted {
            if $0.bytesOut != $1.bytesOut { return $0.bytesOut > $1.bytesOut }
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.provider < $1.provider
        }
    }

    public static func contactKey(process: String, provider: String) -> String {
        "\(process.lowercased())|\(provider)"
    }

    public static func seenContacts(connections: [Connection]) -> Set<String> {
        var keys: Set<String> = []
        for c in connections where c.direction == .outgoing {
            guard let key = matchKey(host: c.endpoint.host) else { continue }
            keys.insert(contactKey(process: c.app.name, provider: key))
        }
        return keys
    }

    public struct NewContact: Sendable, Codable, Hashable {
        public let process: String
        public let provider: String
        public let providerID: String
        public let host: String
        public let bytesOut: UInt64
        public let firstSeen: Date
        public let isExpectedClient: Bool
        public let looksLikeMCPServer: Bool

        public init(process: String, provider: String, providerID: String, host: String,
                    bytesOut: UInt64, firstSeen: Date, isExpectedClient: Bool, looksLikeMCPServer: Bool) {
            self.process = process; self.provider = provider; self.providerID = providerID; self.host = host
            self.bytesOut = bytesOut; self.firstSeen = firstSeen
            self.isExpectedClient = isExpectedClient; self.looksLikeMCPServer = looksLikeMCPServer
        }

        public var message: String {
            "\(process) contacted \(provider) for the first time; verify this AI usage is expected"
        }
    }

    public static func firstContacts(connections: [Connection], previous: Set<String>,
                                    shadowAIOnly: Bool = true) -> (new: [NewContact], keys: Set<String>) {
        struct Acc {
            var process: String
            var providerID: String
            var bytesOut: UInt64 = 0
            var firstSeen = Date.distantFuture
            var host = ""
            var mcp = false
        }
        var pairs: [String: Acc] = [:]
        for c in connections where c.direction == .outgoing {
            guard let providerID = matchKey(host: c.endpoint.host) else { continue }
            let key = contactKey(process: c.app.name, provider: providerID)
            var acc = pairs[key] ?? Acc(process: c.app.name, providerID: providerID)
            acc.bytesOut += c.bytesSent
            acc.firstSeen = min(acc.firstSeen, c.firstSeen)
            if acc.host.isEmpty, c.endpoint.host != nil { acc.host = c.endpoint.displayHost }
            acc.mcp = acc.mcp || looksLikeMCPServer(processName: c.app.name, path: c.app.path)
            pairs[key] = acc
        }

        var new: [NewContact] = []
        for (key, acc) in pairs where !previous.contains(key) {
            guard let row = byKey[acc.providerID] else { continue }
            let expected = isExpectedAIClient(acc.process)
            if shadowAIOnly && expected && !acc.mcp { continue }
            new.append(NewContact(process: acc.process, provider: row.provider, providerID: row.id,
                                  host: acc.host.isEmpty ? "unknown host" : acc.host,
                                  bytesOut: acc.bytesOut, firstSeen: acc.firstSeen,
                                  isExpectedClient: expected, looksLikeMCPServer: acc.mcp))
        }
        let keys = previous.union(Set(pairs.keys))
        let sorted = new.sorted {
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.provider < $1.provider
        }
        return (sorted, keys)
    }


    public struct AIUploadVolume: Sendable, Hashable {
        public let bytesOut: UInt64
        public let window: TimeInterval
        public let providers: [String]
        public var megabytes: Double { Double(bytesOut) / (1024 * 1024) }

        public var message: String {
            String(format: "%.0f MB uploaded to AI services in the last %d min, ", megabytes, Int(window / 60))
            + "mass export pattern (codebase/documents into a model?)"
        }
    }

    public static func uploadVolume(connections: [Connection], window: TimeInterval = 3600, now: Date) -> AIUploadVolume? {
        let cutoff = now.addingTimeInterval(-window)
        var total: UInt64 = 0
        var providers: Set<String> = []
        for c in connections where c.direction == .outgoing && c.lastSeen >= cutoff {
            guard let key = matchKey(host: c.endpoint.host), let name = byKey[key]?.provider else { continue }
            total += c.bytesSent
            providers.insert(name)
        }
        guard total > 0 else { return nil }
        return AIUploadVolume(bytesOut: total, window: window, providers: providers.sorted())
    }
}
