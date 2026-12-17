import Foundation
import Testing
@testable import ENGFCore

private final class Upstreams: DNSQueryTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [DNSUpstream] = []
    var all: [DNSUpstream] { lock.withLock { asked } }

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

@Suite("DNS proxy engine") struct DNSProxyEngineTests {
    private func original() throws -> DNSUpstream { try #require(DNSUpstream(.plain(host: "192.0.2.53", port: 53))) }

    @Test func forwardsToTheServerTheQueryWasMeantForUntilOneIsConfigured() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        let reply = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(reply == Data("relayed".utf8))
        #expect(transport.all == [try original()])
    }

    @Test func theNameOfAParsedQueryIsTheOneInItsBytes() {
        var random = SystemRandomNumberGenerator()
        let seeds = ["www.Example.com", "a-b.x_y.example", "-a.example", "a.example-", "a b.example", "a .", "x. ", "\u{212A}.example", ""].map { name in
            name.isEmpty ? Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]) : query(name)
        }
        var parsed = 0, named = 0
        for round in 0..<20_000 {
            var bytes = seeds[round % seeds.count]
            if round >= seeds.count {
                for _ in 0..<Int.random(in: 1...2, using: &random) { bytes[Int.random(in: 0..<bytes.count, using: &random)] = UInt8.random(in: 0...255, using: &random) }
            }
            guard let packet = try? DNSPacket.parse(bytes) else { continue }
            parsed += 1
            let expected = DNSMessage.query(in: bytes)
            if expected != nil { named += 1 }
            #expect(DNSMessage.query(in: packet) == expected, "\(Array(bytes))")
        }
        #expect(parsed > 1_000 && named > 500)
    }

    @Test func aMalformedQueryIsRefusedAndLoggedAsBefore() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(domainResolvers: ["corp.example 203.0.113.7"]))
        let broken = query("www.corp.example") + Data([1, 2, 3])
        #expect((try? DNSPacket.parse(broken)) == nil && DNSMessage.query(in: broken)?.name == "www.corp.example")
        for bad in [broken, Data(), Data([1, 2, 3]), query("www.corp.example").dropLast(2), Data(count: DNSWire.maxMessageBytes + 1)] {
            #expect(await engine.resolve(Data(bad), originalHost: "192.0.2.53", originalPort: 53) == nil)
        }
        #expect(transport.all.isEmpty)
        let log = engine.queryLog.snapshot().entries
        #expect(log.map(\.result) == Array(repeating: .refused, count: 5) && log.allSatisfy { $0.name.isEmpty })
    }

    @Test func usesTheConfiguredUpstream() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(upstream: "198.51.100.1"))
        _ = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(transport.all.map(\.host) == ["198.51.100.1"])
    }

    @Test func anApplicationsOwnResolverAnswersItAndItsHelpersOnly() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.example"], upstream: "198.51.100.1",
                                       applicationResolvers: ["org.example.app 203.0.113.9"]))
        for app in ["org.example.app", "org.example.App.helper", "org.example.apple", nil] {
            _ = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53, application: app)
        }
        _ = await engine.resolve(query("x.ads.example"), originalHost: "192.0.2.53", originalPort: 53, application: "org.example.app")
        #expect(transport.all.map(\.host) == ["203.0.113.9", "203.0.113.9", "198.51.100.1", "198.51.100.1"])
    }

    @Test func networkDNSEndsByItselfAtTheGivenTime() async throws {
        final class Now: @unchecked Sendable { let lock = NSLock(); var value = Date(timeIntervalSince1970: 1_000)
            func get() -> Date { lock.withLock { value } }
            func set(_ date: Date) { lock.withLock { value = date } } }
        let now = Now()
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport, clock: { now.get() })
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.example"], upstream: "198.51.100.1",
                                       applicationResolvers: ["org.example.app 203.0.113.9"], domainResolvers: ["corp.example 203.0.113.7"],
                                       networkDNSUntil: Date(timeIntervalSince1970: 1_300)))
        for name in ["example.com", "x.corp.example"] {
            _ = await engine.resolve(query(name), originalHost: "192.0.2.53", originalPort: 53, application: "org.example.app")
        }
        let blocked = try #require(await engine.resolve(query("x.ads.example"), originalHost: "192.0.2.53", originalPort: 53))
        #expect(try DNSPacket.parse(blocked).responseCode == .notExistent)
        #expect(transport.all == [try original(), try original()])
        now.set(Date(timeIntervalSince1970: 1_300))
        _ = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53)
        _ = await engine.resolve(query("x.corp.example"), originalHost: "192.0.2.53", originalPort: 53)
        _ = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53, application: "org.example.app")
        #expect(transport.all.suffix(3).map(\.host) == ["198.51.100.1", "203.0.113.7", "203.0.113.9"])
    }

    @Test func settingsSavedWithoutAnEndTimeStillDecode() throws {
        let old = Data(#"{"blockedSuffixes":[],"overrides":[],"sinkholeAddress":"","upstream":"1.1.1.1"}"#.utf8)
        let decoded = try #require(DNSProxySettings(data: old))
        #expect(decoded.networkDNSUntil == nil)
        let until = Date(timeIntervalSince1970: 5_000)
        let encoded = try #require(DNSProxySettings(networkDNSUntil: until).encoded())
        let round = try #require(DNSProxySettings(data: encoded))
        #expect(round.networkDNSUntil == until && round.usesNetworkDNS(at: until.addingTimeInterval(-1)) && !round.usesNetworkDNS(at: until))
    }

    @Test func answersBlockedAndOverriddenNamesItself() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.example"], overrides: ["10.0.0.5 nas.example", "nonsense"],
                                       sinkholeAddress: "10.0.0.9"))
        let blocked = try #require(await engine.resolve(query("x.ads.example"), originalHost: "192.0.2.53", originalPort: 53))
        #expect(DNSMessage.answers(in: blocked)?.addresses == ["10.0.0.9"])
        let overridden = try #require(await engine.resolve(query("nas.example"), originalHost: "192.0.2.53", originalPort: 53))
        #expect(DNSMessage.answers(in: overridden)?.addresses == ["10.0.0.5"])
        #expect(transport.all.isEmpty)
    }

    @Test func withoutASinkholeBlockedNamesDoNotExist() async throws {
        let engine = DNSProxyEngine(transport: Upstreams())
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.example"]))
        let reply = try #require(await engine.resolve(query("ads.example"), originalHost: "192.0.2.53", originalPort: 53))
        #expect(try DNSPacket.parse(reply).responseCode == .notExistent)
    }

    @Test func theUpstreamsOwnNameGoesToTheOriginalServer() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(upstream: "https://doh.example.net/dns-query"))
        _ = await engine.resolve(query("doh.example.net"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(transport.all == [try original()])
    }

    @Test func aBackupsNameGoesToTheConfiguredServer() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(upstream: "https://dns.quad9.net/dns-query"))
        #expect(DNSProxySettings(upstream: "https://dns.quad9.net/dns-query").backupUpstreams.map(\.host).contains("dns.google"))
        _ = await engine.resolve(query("dns.google"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(transport.all.first?.host == "dns.quad9.net")
    }

    @Test func settingsSurviveEncodingAndAreBounded() throws {
        let settings = DNSProxySettings(blockedSuffixes: ["a.example"], overrides: ["10.0.0.5 b.example"], sinkholeAddress: "::", upstream: "9.9.9.9")
        #expect(DNSProxySettings(data: try #require(settings.encoded())) == settings)
        #expect(DNSProxySettings(data: Data(repeating: 0x20, count: DNSProxySettings.maximumBytes + 1)) == nil)
    }
}

extension DNSProxyEngineTests {
    @Test func forwardsToALinkLocalServerWithItsInterface() async {
        let transport = Upstreams()
        let reply = await DNSProxyEngine(transport: transport).resolve(query("example.com"), originalHost: "fe80::1%en0", originalPort: 53)
        #expect(reply == Data("relayed".utf8))
        #expect(transport.all.map(\.host) == ["fe80::1%en0"])
    }

    @Test func holdsTheLargestBlockedSetTheAppSends() throws {
        let names = (0..<DNSFirewallPolicy.maxBlockedSuffixes).map { "tracker-number-\($0).advertising.example" }
        let data = try #require(DNSProxySettings(blockedSuffixes: names).encoded())
        #expect(DNSProxySettings(data: data) != nil)
    }
}
