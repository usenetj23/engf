import Foundation
import Testing
@testable import ENGFCore


private let epoch = Date(timeIntervalSince1970: 1_800_000_000)
private let allow = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")

private func aiApp(_ name: String, path: String = "/usr/bin/tool") -> AppIdentity {
    AppIdentity(name: name, path: path, signing: CodeSigning(kind: .unsigned))
}

private func aiFlow(_ application: AppIdentity, host: String?, sent: UInt64, received: UInt64 = 1_000,
                    direction: TrafficDirection = .outgoing, port: UInt16 = 443) -> Connection {
    Connection(app: application,
               endpoint: Endpoint(host: host, ip: "203.0.113.50", port: port, transport: .tcp),
               direction: direction, bytesSent: sent, bytesReceived: received,
               firstSeen: epoch, lastSeen: epoch.addingTimeInterval(60), verdict: allow)
}

@Suite("AIWatch provider registry")
struct AIWatchTests {

    @Test("Registry carries Wiretap's 21 providers plus eNGF's agent platforms")
    func registryShape() {
        #expect(AIWatch.registry.filter(\.isWiretapEntry).count == 21)
        #expect(AIWatch.registry.filter { !$0.isWiretapEntry }.map(\.id)
                == ["ollama", "windsurf", "replit", "lovable", "bolt", "character_ai", "poe", "manus"])
        #expect(Set(AIWatch.registry.map(\.id)).count == AIWatch.registry.count)
        let openai = AIWatch.registry.first { $0.id == "openai" }
        #expect(openai?.domains == ["api.openai.com", "chatgpt.com", "openai.com", "oaiusercontent.com"])
        let cursor = AIWatch.registry.first { $0.id == "cursor" }
        #expect(cursor?.domains == ["api2.cursor.sh", "api3.cursor.sh", "cursor.sh", "repo42.cursor.sh"])
        #expect(AIWatch.registry.first { $0.id == "xai" }?.addedByENGF == ["x.ai", "grok.com"])
        #expect(AIWatch.registry.allSatisfy { entry in
            entry.domains.allSatisfy { $0 == $0.lowercased() && !$0.hasPrefix(".") && !$0.contains(" ") } })
    }


    @Test("Provider endpoints match, including deep subdomains")
    func matchesProvidersAndSubdomains() {
        #expect(AIWatch.match(host: "api.openai.com") == "OpenAI")
        #expect(AIWatch.match(host: "chatgpt.com") == "OpenAI")
        #expect(AIWatch.match(host: "cdn.oaiusercontent.com") == "OpenAI")
        #expect(AIWatch.match(host: "api.anthropic.com") == "Anthropic")
        #expect(AIWatch.match(host: "my-deploy.openai.azure.com") == "Azure OpenAI")
        #expect(AIWatch.match(host: "API.GitHubCopilot.com") == "Microsoft Copilot")
        #expect(AIWatch.match(host: "api-inference.huggingface.co") == "Hugging Face")
        #expect(AIWatch.match(host: "gemini.google.com") == "Google AI")
        #expect(AIWatch.match(host: "aistudio.google.com") == "Google AI")
        #expect(AIWatch.match(host: "api.x.ai") == "xAI")
        #expect(AIWatch.match(host: "grok.com") == "xAI")
        #expect(AIWatch.match(host: "bolt.new") == "Bolt")
        #expect(AIWatch.match(host: "poe.com") == "Poe")
        #expect(AIWatch.match(host: "trailing-dot.openai.com.") == "OpenAI")
        #expect(AIWatch.matchKey(host: "api.deepseek.com") == "deepseek")
    }

    @Test("Look-alikes, unrelated hosts and IP literals never match")
    func rejectsLookalikes() {
        #expect(AIWatch.match(host: "openai.example.com") == nil)
        #expect(AIWatch.match(host: "notopenai.com") == nil)
        #expect(AIWatch.match(host: "openai.ru") == nil)
        #expect(AIWatch.match(host: "openai.com.attacker.co") == nil)
        #expect(AIWatch.match(host: "groq.example") == nil)
        #expect(AIWatch.match(host: "github.com") == nil)
        #expect(AIWatch.match(host: nil) == nil)
        #expect(AIWatch.match(host: "") == nil)
        #expect(AIWatch.match(host: "203.0.113.50") == nil)
    }

    @Test("The registrable-domain pass catches endpoints that are not literal subdomains")
    func registrableDomainPass() {
        #expect(AIWatch.matchKey(host: "api.groq.com") == "groq")
        #expect(AIWatch.match(host: "eu.groq.com") == "Groq")
        #expect(AIWatch.match(host: "eu.cohere.ai") == "Cohere")
        #expect(AIWatch.match(host: "bedrock-runtime.us-east-1.amazonaws.com") == nil)
    }


    @Test("perProcessMatrix reports uploads per process and provider, largest first")
    func matrixPerProcessAndProvider() {
        let terminal = aiApp("Terminal")
        let cursor = aiApp("Cursor", path: "/Applications/Cursor.app/Contents/MacOS/Cursor")
        let connections = [
            aiFlow(terminal, host: "api.openai.com", sent: 5_000_000),
            aiFlow(cursor, host: "api.anthropic.com", sent: 2_300_000, received: 300_000),
            aiFlow(cursor, host: "cdn.oaiusercontent.com", sent: 120_000),
            aiFlow(terminal, host: "github.com", sent: 9_000_000),
            aiFlow(cursor, host: "api.anthropic.com", sent: 7_000_000, direction: .incoming),
        ]
        let totals = ConnectionTotals()
        totals.put(connections)
        let rows = AIWatch.perProcessMatrix(totals, since: .distantPast)
        #expect(rows.map(\.provider) == ["OpenAI", "Anthropic", "OpenAI"])
        #expect(rows.map(\.process) == ["Terminal", "Cursor", "Cursor"])
        #expect(rows[0].bytesOut == 5_000_000)
        #expect(rows[1].bytesOut == 2_300_000 && rows[1].bytesIn == 300_000)
        #expect(rows[1].contacts == 1)
    }


    @Test("An unexpected process reaching a model provider is a first contact")
    func shadowAIFirstContact() throws {
        let terminal = aiApp("Terminal", path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")
        let cursor = aiApp("Cursor", path: "/Applications/Cursor.app/Contents/MacOS/Cursor")
        let connections = [
            aiFlow(terminal, host: "api.openai.com", sent: 4_200),
            aiFlow(cursor, host: "api.anthropic.com", sent: 900),
            aiFlow(terminal, host: "news.example", sent: 10_000),
        ]

        let first = AIWatch.firstContacts(connections: connections, previous: [])
        let contact = try #require(first.new.first)
        #expect(first.new.count == 1)
        #expect(contact.process == "Terminal")
        #expect(contact.provider == "OpenAI" && contact.providerID == "openai")
        #expect(contact.host == "api.openai.com" && contact.bytesOut == 4_200)
        #expect(!contact.isExpectedClient)
        #expect(contact.message.contains("contacted OpenAI for the first time"))

        #expect(first.keys.contains(AIWatch.contactKey(process: "cursor", provider: "anthropic")))
        let second = AIWatch.firstContacts(connections: connections, previous: first.keys)
        #expect(second.new.isEmpty)

        let all = AIWatch.firstContacts(connections: connections, previous: [], shadowAIOnly: false)
        #expect(all.new.map(\.process) == ["Cursor", "Terminal"])
        #expect(all.new.first?.isExpectedClient == true)
    }

    @Test("A known AI client still counts when it looks like an MCP server")
    func mcpShapedClientStillAlerts() throws {
        let code = aiApp("code", path: "/Users/me/tools/mcp-server/code")
        let contact = AIWatch.firstContacts(connections: [aiFlow(code, host: "api.openai.com", sent: 800)],
                                            previous: []).new
        #expect(contact.count == 1)
        #expect(contact.first?.isExpectedClient == true)
        #expect(contact.first?.looksLikeMCPServer == true)

        #expect(AIWatch.looksLikeMCPServer(processName: "weather-mcp-server", path: nil))
        #expect(AIWatch.looksLikeMCPServer(processName: "server", path: "/opt/modelcontextprotocol/server.js"))
        #expect(!AIWatch.looksLikeMCPServer(processName: "mcp-filesystem"))
        #expect(!AIWatch.looksLikeMCPServer(processName: "Safari", path: "/Applications/Safari.app"))
        #expect(AIWatch.isExpectedAIClient("claude-code"))
        #expect(AIWatch.isExpectedAIClient("Code - Insiders"))
        #expect(!AIWatch.isExpectedAIClient("Terminal"))
        #expect(AIWatch.isExpectedAIClient("cursor-fork-x"))
    }

    @Test("seenContacts mirrors the keys firstContacts diffs against")
    func seenKeysAgree() {
        let connections = [aiFlow(aiApp("Terminal"), host: "api.openai.com", sent: 1),
                           aiFlow(aiApp("Terminal"), host: "example.org", sent: 1)]
        let keys = AIWatch.seenContacts(connections: connections)
        #expect(keys == [AIWatch.contactKey(process: "Terminal", provider: "openai")])
        let diff = AIWatch.firstContacts(connections: connections, previous: keys)
        #expect(diff.new.isEmpty)
    }


    @Test("Upload volume to AI endpoints is totalled inside the window")
    func uploadSpikeVolume() throws {
        let connections = [aiFlow(aiApp("Terminal"), host: "api.openai.com", sent: 40 * 1_048_576),
                           aiFlow(aiApp("Terminal"), host: "api.anthropic.com", sent: 20 * 1_048_576),
                           aiFlow(aiApp("Terminal"), host: "example.org", sent: 30 * 1_048_576)]
        let volume = try #require(AIWatch.uploadVolume(connections: connections, window: 3_600,
                                                      now: epoch.addingTimeInterval(600)))
        #expect(volume.bytesOut == 60 * 1_048_576)
        #expect(volume.providers == ["Anthropic", "OpenAI"])
        #expect(volume.message.hasPrefix("60 MB uploaded to AI services in the last 60 min"))
        #expect(AIWatch.uploadVolume(connections: [aiFlow(aiApp("Terminal"), host: "example.org", sent: 10)],
                                     window: 3_600, now: epoch) == nil)
        #expect(AIWatch.uploadVolume(connections: connections, window: 10, now: epoch.addingTimeInterval(600)) == nil)
    }
}
