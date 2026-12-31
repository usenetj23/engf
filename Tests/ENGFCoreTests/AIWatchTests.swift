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


    private func findings(_ connections: [Connection], known: Set<String> = [], uploads: [String: UInt64] = [:], now: Date = epoch) -> ProgramWatch.Findings {
        var watch = ProgramWatch()
        watch.knownContacts = known
        return watch.findings(in: connections, uploads: uploads, now: now)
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

        let first = findings(connections)
        let contact = try #require(first.newContacts.first)
        #expect(first.newContacts.count == 1)
        #expect(contact.entity == "Terminal" && contact.kind == .shadowAI && contact.occurredAt == epoch)
        #expect(contact.message.contains("contacted OpenAI for the first time"))

        #expect(first.contactKeys == ["cursor|anthropic", "terminal|openai"])
        let second = findings(connections, known: Set(first.contactKeys))
        #expect(second.newContacts.isEmpty && second.contactKeys.isEmpty)
    }

    @Test("A known AI client still counts when it looks like an MCP server")
    func mcpShapedClientStillAlerts() {
        let code = aiApp("code", path: "/Users/me/tools/mcp-server/code")
        #expect(findings([aiFlow(code, host: "api.openai.com", sent: 800)]).newContacts.map(\.entity) == ["code"])

        #expect(AIWatch.looksLikeMCPServer(processName: "weather-mcp-server", path: nil))
        #expect(AIWatch.looksLikeMCPServer(processName: "server", path: "/opt/modelcontextprotocol/server.js"))
        #expect(!AIWatch.looksLikeMCPServer(processName: "mcp-filesystem"))
        #expect(!AIWatch.looksLikeMCPServer(processName: "Safari", path: "/Applications/Safari.app"))
        #expect(AIWatch.isExpectedAIClient("claude-code"))
        #expect(AIWatch.isExpectedAIClient("Code - Insiders"))
        #expect(!AIWatch.isExpectedAIClient("Terminal"))
        #expect(AIWatch.isExpectedAIClient("cursor-fork-x"))
    }

    @Test("No more than 4,096 contacts are remembered")
    func contactsAreBounded() {
        let connections = [aiFlow(aiApp("a"), host: "api.openai.com", sent: 1), aiFlow(aiApp("b"), host: "api.openai.com", sent: 1)]
        let found = findings(connections, known: Set((0..<4_095).map { "p\($0)|openai" }))
        #expect(found.contactKeys == ["a|openai"] && found.newContacts.count == 2)
    }


    private func flow(_ host: String, sent: UInt64, first: TimeInterval, last: TimeInterval) -> Connection {
        Connection(app: aiApp("Terminal"), endpoint: Endpoint(host: host, ip: "203.0.113.50", port: 443, transport: .tcp), bytesSent: sent,
                   firstSeen: epoch.addingTimeInterval(first), lastSeen: epoch.addingTimeInterval(last), verdict: allow)
    }

    private static let megabyte: UInt64 = 1_048_576

    private func volume(_ meter: UploadMeter, _ connections: [Connection], now: Date) -> SecurityAlert? {
        findings(connections, uploads: meter.observe(ConnectionList(connections), now: now), now: now).aiExport
    }

    @Test("Uploads to AI endpoints that began inside the window count in full, others not at all")
    func uploadVolumeOfNewRecords() throws {
        let meter = UploadMeter()
        let observed = volume(meter, [flow("api.openai.com", sent: 40 * Self.megabyte, first: 0, last: 60),
                                      flow("api.anthropic.com", sent: 20 * Self.megabyte, first: 0, last: 60),
                                      flow("example.org", sent: 30 * Self.megabyte, first: 0, last: 60)],
                                     now: epoch.addingTimeInterval(600))
        let volume = try #require(observed)
        #expect(volume.appNames == ["Anthropic", "OpenAI"] && volume.entity == "ai-services")
        #expect(volume.message.hasPrefix("60 MB uploaded to AI services in the last 60 min"))
    }

    @Test("Bytes a long lived record gathered before the window are not counted as recent")
    func uploadVolumeOfOldRecords() {
        let weekAgo: TimeInterval = -7 * 86_400
        let meter = UploadMeter()
        let first = volume(meter, [flow("api.anthropic.com", sent: 1_200 * Self.megabyte, first: weekAgo, last: 0)], now: epoch)
        let grown = [flow("api.anthropic.com", sent: 1_260 * Self.megabyte, first: weekAgo, last: 300)]
        let second = volume(meter, grown, now: epoch.addingTimeInterval(300))
        let unchanged = volume(meter, grown, now: epoch.addingTimeInterval(600))
        let later = volume(meter, grown, now: epoch.addingTimeInterval(4_000))
        #expect(first == nil)
        #expect(second?.message.hasPrefix("60 MB") == true)
        #expect(unchanged?.message.hasPrefix("60 MB") == true)
        #expect(later == nil, "older than the window")
    }

    @Test("What a record sent while it was left out counts when it returns")
    func uploadVolumeOfReturningRecord() {
        let old: TimeInterval = -7 * 86_400
        let meter = UploadMeter()
        _ = volume(meter, [flow("api.anthropic.com", sent: 100 * Self.megabyte, first: old, last: 0)], now: epoch)
        _ = volume(meter, [], now: epoch.addingTimeInterval(2 * 86_400))
        let back = volume(meter, [flow("api.anthropic.com", sent: 300 * Self.megabyte, first: old, last: 3 * 86_400)],
                                 now: epoch.addingTimeInterval(3 * 86_400 + 30))
        #expect(back?.message.hasPrefix("200 MB") == true)
    }

    @Test("A record that was cleared and began again counts its new bytes")
    func uploadVolumeAfterClearing() {
        let meter = UploadMeter()
        let first = volume(meter, [flow("api.openai.com", sent: 500 * Self.megabyte, first: -86_400, last: 0)], now: epoch)
        let second = volume(meter, [flow("api.openai.com", sent: 70 * Self.megabyte, first: 30, last: 60)], now: epoch.addingTimeInterval(60))
        #expect(first == nil)
        #expect(second?.message.hasPrefix("70 MB") == true)
    }

    @Test("An upload spike is what a connection sent lately, not what its record gathered in weeks")
    func uploadSpikeCountsTheLastHour() {
        let weekAgo: TimeInterval = -7 * 86_400
        func spikes(_ record: Connection, _ meter: UploadMeter, at time: TimeInterval) -> [String] {
            let now = epoch.addingTimeInterval(time)
            return SecurityAlertEngine.evaluate(connections: [record], uploads: meter.observe(ConnectionList([record]), now: now), now: now)
                .filter { $0.kind == .uploadSpike }.map(\.message)
        }
        let meter = UploadMeter()
        #expect(spikes(flow("files.example.org", sent: 7_600 * Self.megabyte, first: weekAgo, last: 0), meter, at: 0).isEmpty)
        #expect(spikes(flow("files.example.org", sent: 7_601 * Self.megabyte, first: weekAgo, last: 60), meter, at: 60).isEmpty)
        let sent = spikes(flow("files.example.org", sent: 7_700 * Self.megabyte, first: weekAgo, last: 600), meter, at: 600)
        #expect(sent.count == 1)
        #expect(sent.first?.contains("sent 100 MB to files.example.org within an hour") == true)
    }

    @Test("An upload that ended before a pass that comes hours late still counts, once")
    func meterAfterSleep() {
        let meter = UploadMeter()
        _ = meter.observe(ConnectionList([flow("a.example.org", sent: 10, first: -90_000, last: 0)]), now: epoch)
        let grown = flow("a.example.org", sent: 510, first: -90_000, last: 30), new = flow("b.example.org", sent: 700, first: 5, last: 40)
        #expect(meter.observe(ConnectionList([grown, new]), now: epoch.addingTimeInterval(7_200)) == [grown.id: 500, new.id: 700])
        #expect(meter.observe(ConnectionList([grown, new]), now: epoch.addingTimeInterval(7_260)).isEmpty)
    }

    @Test("Counts of records that are gone are dropped, the others kept")
    func meterForgetsGoneRecords() {
        let meter = UploadMeter()
        let kept = flow("a.example.org", sent: 10, first: -7_200, last: 0), gone = flow("b.example.org", sent: 10, first: -7_200, last: 0)
        _ = meter.observe(ConnectionList([kept, gone]), now: epoch)
        meter.forgetConnections([gone.id])
        #expect(meter.connectionCount == 1)
        let again = [flow("a.example.org", sent: 15, first: -7_200, last: 60), flow("b.example.org", sent: 15, first: -7_200, last: 60)]
        #expect(meter.observe(ConnectionList(again), now: epoch.addingTimeInterval(60)) == [kept.id: 5])
    }
}
