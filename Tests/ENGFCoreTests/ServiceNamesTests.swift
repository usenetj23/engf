import Foundation
import Testing
@testable import ENGFCore

@Suite("Service names") struct ServiceNamesTests {
    @Test(arguments: [
        ("i.scdn.co", "Spotify"), ("I.SCDN.CO.", "Spotify"), ("spotify.com", "Spotify"), ("rr1.nflxvideo.net", "Netflix"), ("wss-primary.slack.com", "Slack"),
        ("gemini.google.com", "Gemini"), ("raw.githubusercontent.com", "GitHub"),
        ("scontent.fbcdn.net", "Meta"), ("www.facebook.com", "Facebook"), ("api.openai.com", "OpenAI"), ("chatgpt.com", "ChatGPT"),
        ("api.anthropic.com", "Anthropic"), ("claude.ai", "Claude"), ("is1-ssl.mzstatic.com", "Apple Media"),
        ("i.scdn.com", nil), ("huggingface.com", nil), ("x.community", nil),
        ("www.google.com", nil), ("notspotify.com", nil), ("spotify.com.evil.net", nil), ("192.0.2.1", nil), ("", nil), (nil, nil),
    ] as [(String?, String?)])
    func namesAHost(host: String?, name: String?) {
        #expect(ServiceNames.name(of: host) == name)
    }

    @Test("a server that many services share has no name", arguments: [
        "d111111abcdef8.cloudfront.net", "s3.amazonaws.com", "audio-ak-spotify-com.akamaized.net", "e1.akamaiedge.net", "x.fastly.net", "x.cloudflare.net",
        "onedscolprdcus65.centralus.cloudapp.azure.com", "x.blob.core.windows.net", "x.googleusercontent.com", "rr1.googlevideo.com", "o1.ingest.sentry.io",
        "api.segment.io", "x.github.io",
    ])
    func sharedServers(host: String) {
        #expect(ServiceNames.name(of: host) == nil)
    }

    @Test func eachDomainBelongsToOneService() {
        for (name, domains) in ServiceNames.all {
            for domain in domains {
                #expect(domain == DomainName.normalize(domain))
                let owners = ServiceNames.all.filter { $0.domains.contains { domain == $0 || domain.hasSuffix("." + $0) } }.map(\.name)
                #expect(owners == [name], "\(domain)")
            }
        }
        #expect(Set(ServiceNames.all.map(\.name)).count == ServiceNames.all.count)
    }

    @Test("the connections, the history and the log find the same", arguments: [
        ("service:spotify", [0, 1]), ("Service:SPOT", [0, 1]), ("-service:spotify", [2, 3, 4]), ("spotify", [0, 1, 3]), ("-spotify", [2, 4]),
        ("service:nothing", []), ("service:spotify OR service:github", [0, 1, 2]), ("service:spotify host:scdn.co", [0]), ("service:\"Apple Media\"", []),
    ] as [(String, [Int])])
    func searches(text: String, expected: [Int]) async throws {
        let hosts = ["i.scdn.co", "Spotify.com.", "api.github.com", "spotify.example", "i.scdn.com"]
        let query = ConnectionQuery.parse(text)
        let connections = hosts.map { host in
            Connection(app: AppIdentity(name: "Music", bundleID: "com.example.music", path: "/Applications/Music.app", signing: .adHoc),
                       endpoint: Endpoint(host: host, ip: "192.0.2.1", port: 443, transport: .tcp), direction: .outgoing,
                       verdict: Verdict(action: .allow, source: .oneTimeDecision, reason: "test"))
        }
        #expect(connections.indices.filter { query.matches(connections[$0]) } == expected)
        let list = ConnectionList(entries: connections.map { ConnectionList.Entry($0) }[...])
        #expect(SearchHistory().narrowed(list, by: query, in: .init()).map(\.id) == expected.map { connections[$0].id })

        let store = try Store(location: .memory), index = LogIndex(), start = Date(timeIntervalSince1970: 1_800_000_000)
        try await store.append(log: hosts.enumerated().map { number, host in
            LogEntry(at: start.addingTimeInterval(Double(number)), appID: "com.example.music", appName: "Music", action: .allow, host: host, ip: "192.0.2.1", port: 443,
                     transport: .tcp, direction: .outgoing, interface: "en0", country: "SE", reason: "Rule")
        })
        try await store.refresh(index, last: nil)
        #expect(index.select(LogQuery(text: text)).ids.reversed() == expected.map { Int64($0 + 1) })
    }
}
