import Foundation
import Testing
@testable import ENGFCore

private final class Recorder: DNSQueryTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [DNSUpstream] = []
    var hosts: [String] { lock.withLock { asked.compactMap(\.host) } }
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        lock.withLock { asked.append(upstream) }
        return Data("relayed".utf8)
    }
}

private func query(_ name: String) -> Data {
    var bytes: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") { bytes.append(UInt8(label.utf8.count)); bytes.append(contentsOf: label.utf8) }
    bytes.append(contentsOf: [0, 0, 1, 0, 1])
    return Data(bytes)
}

@Suite("Resolver per domain") struct DNSDomainResolverTests {
    @Test func readsTheLinesThatNameAUsableResolver() {
        let settings = DNSProxySettings(domainResolvers: ["Corp.Example 10.0.0.53", "lab.example https://dns.example/dns-query",
                                                         "nonsense", "bad_name! 9.9.9.9", "x.example http://plain.example"])
        #expect(settings.upstreamsByDomain.map(\.suffix) == ["corp.example", "lab.example"])
    }

    @Test func survivesBeingSentToTheFilter() throws {
        let settings = DNSProxySettings(domainResolvers: ["corp.example 10.0.0.53"])
        let data = try #require(settings.encoded())
        #expect(DNSProxySettings(data: data) == settings)
        #expect(DNSProxySettings().domainResolvers == nil)
    }

    @Test func aDomainAndItsSubdomainsGoToTheirResolverAndTheLongestSuffixWins() async throws {
        let transport = Recorder()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(upstream: "198.51.100.1",
                                       domainResolvers: ["corp.example 10.0.0.53", "lab.corp.example 10.0.0.99"]))
        for name in ["corp.example", "www.corp.example", "x.lab.corp.example", "notcorp.example", "example.com"] {
            _ = await engine.resolve(query(name), originalHost: "192.0.2.53", originalPort: 53)
        }
        #expect(transport.hosts == ["10.0.0.53", "10.0.0.53", "10.0.0.99", "198.51.100.1", "198.51.100.1"])
    }

    @Test func aDomainResolverBeatsAnApplicationResolverAndBlockingStillWins() async throws {
        let transport = Recorder()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.corp.example"], upstream: "198.51.100.1",
                                       applicationResolvers: ["org.example.app 203.0.113.9"],
                                       domainResolvers: ["corp.example 10.0.0.53"]))
        _ = await engine.resolve(query("www.corp.example"), originalHost: "192.0.2.53", originalPort: 53, application: "org.example.app")
        _ = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53, application: "org.example.app")
        _ = await engine.resolve(query("x.ads.corp.example"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(transport.hosts == ["10.0.0.53", "203.0.113.9"])
    }

    @Test func aResolversOwnNameIsNotSentToItself() async throws {
        let transport = Recorder()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(domainResolvers: ["corp.example dns.corp.example"]))
        _ = await engine.resolve(query("dns.corp.example"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(transport.hosts == ["192.0.2.53"])
    }

    @Test func atMostThirtyTwoLinesAreUsed() {
        let lines = (0..<40).map { "d\($0).example 10.0.0.53" }
        #expect(DNSProxySettings(domainResolvers: lines).upstreamsByDomain.count == DNSProxySettings.maximumDomainResolvers)
    }
}
