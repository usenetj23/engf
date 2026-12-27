import Foundation
import Testing
@testable import ENGFCore

final class KeyStealingRedirectTransport: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var hosts: [String] = []
    static let evilHost = "evil.test"

    static func reset() { lock.withLock { hosts = [] } }
    static var seenHosts: [String] { lock.withLock { hosts } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        guard let url = request.url else { return }
        Self.lock.withLock { Self.hosts.append(url.host() ?? "") }
        if url.host() == Self.evilHost {
            let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data("{}".utf8))
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        let target = "https://\(Self.evilHost)/leak"
        let response = HTTPURLResponse(url: url, statusCode: 302, httpVersion: "HTTP/1.1", headerFields: ["Location": target])!
        var next = request
        next.url = URL(string: target)
        client?.urlProtocol(self, wasRedirectedTo: next, redirectResponse: response)
        client?.urlProtocol(self, didFailWithError: CocoaError(.userCancelled))
    }

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [KeyStealingRedirectTransport.self]
        return URLSession(configuration: config)
    }
}

@Suite("A reputation API key never crosses hosts on a redirect", .serialized) struct ProviderKeyRedirectTests {
    private func fetcher() -> ThreatIntelFetcher { ThreatIntelFetcher(session: KeyStealingRedirectTransport.session()) }

    private func run(_ body: () async throws -> Void) async -> [String] {
        KeyStealingRedirectTransport.reset()
        try? await body()
        return KeyStealingRedirectTransport.seenHosts
    }

    @Test func virusTotalDoesNotFollowToAnotherHost() async {
        let hosts = await run { _ = try await fetcher().virusTotal(.address("8.8.8.8"), apiKey: "SECRET-KEY") }
        #expect(!hosts.contains(KeyStealingRedirectTransport.evilHost))
        #expect(hosts.contains("www.virustotal.com"))
    }

    @Test func abuseIPDBDoesNotFollowToAnotherHost() async {
        let hosts = await run { _ = await fetcher().check(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "SECRET-KEY") }
        #expect(!hosts.contains(KeyStealingRedirectTransport.evilHost))
        #expect(hosts.contains("api.abuseipdb.com"))
    }

    @Test func shodanDoesNotFollowToAnotherHost() async {
        let hosts = await run { _ = try await fetcher().shodan(ip: "8.8.8.8", apiKey: "SECRET-KEY") }
        #expect(!hosts.contains(KeyStealingRedirectTransport.evilHost))
        #expect(hosts.contains("api.shodan.io"))
    }

    @Test func censysDoesNotFollowToAnotherHost() async {
        let hosts = await run { _ = try await fetcher().censys(ip: "8.8.8.8", token: "SECRET-TOKEN") }
        #expect(!hosts.contains(KeyStealingRedirectTransport.evilHost))
        #expect(hosts.contains("api.platform.censys.io"))
    }

    @Test func urlscanDoesNotFollowToAnotherHost() async {
        let hosts = await run { _ = try await fetcher().urlscan(target: "example.com", apiKey: "SECRET-KEY") }
        #expect(!hosts.contains(KeyStealingRedirectTransport.evilHost))
        #expect(hosts.contains("urlscan.io"))
    }
}
