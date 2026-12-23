import Foundation
import Testing
@testable import ENGFCore

@Suite("Encrypted DNS servers reached by address") struct DNSBootstrapTests {
    @Test func addressesAfterTheServerAreRead() throws {
        let doh = try #require(DNSUpstream.parse("https://dns.example/dns-query 192.0.2.1 2001:db8::1"))
        #expect(doh.url == "https://dns.example/dns-query" && doh.addresses == ["192.0.2.1", "2001:db8::1"])
        #expect(doh.bootstrapAddresses == ["192.0.2.1", "2001:db8::1"])
        let dot = try #require(DNSUpstream.parse("resolver.example:853 192.0.2.7"))
        #expect(dot.bootstrapAddresses == ["192.0.2.7"])
        #expect(DNSUpstream.parse("quic://resolver.example 192.0.2.8")?.bootstrapAddresses == ["192.0.2.8"])
    }

    @Test func whatIsNotAnAddressOrIsPlainDNSIsRefused() {
        #expect(DNSUpstream.parse("https://dns.example/dns-query not-an-address") == nil)
        #expect(DNSUpstream.parse("resolver.example 192.0.2.1") == nil, "plain DNS is seen by the network anyway")
        #expect(DNSUpstream.parse("https://dns.example/dns-query 192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 192.0.2.5") == nil)
        for junk in ["0.0.0.0", "127.0.0.1", "fe80::1", "fe80::1%en0", "224.0.0.1", "255.255.255.255", "192.0.2.1 192.0.2.1"] {
            #expect(DNSUpstream.parse("https://dns.example/dns-query \(junk)") == nil, "\(junk)")
        }
        #expect(DNSUpstream.parse("https://1.1.1.1/dns-query 9.9.9.9") == nil, "an address would never be used")
        #expect(DNSUpstream.parse("https://dns.quad9.net./dns-query")?.bootstrapAddresses == ["9.9.9.9", "149.112.112.112"])
    }

    @Test func knownServersNeedNoAddressesAndAddressesAreNotUsedForAnAddress() throws {
        #expect(DNSUpstream.parse("https://dns.quad9.net/dns-query")?.bootstrapAddresses == ["9.9.9.9", "149.112.112.112"])
        #expect(DNSUpstream.parse("https://DNS.Google/dns-query")?.bootstrapAddresses == ["8.8.8.8", "8.8.4.4"])
        #expect(DNSUpstream.parse("https://1.1.1.1/dns-query")?.bootstrapAddresses == [])
        #expect(DNSUpstream.parse("https://unknown.example/dns-query")?.bootstrapAddresses == [])
        #expect(DNSUpstream.parse("https://dns.quad9.net/dns-query 192.0.2.9")?.bootstrapAddresses == ["192.0.2.9"])
    }

    @Test func everyPresetNamedByHostIsKnownExceptNextDNS() {
        for preset in DNSResolverPreset.all {
            guard let upstream = DNSUpstream.parse(preset.address), let host = upstream.host, IPAddress(host) == nil else { continue }
            #expect(upstream.bootstrapAddresses.isEmpty == (preset.name == "NextDNS"), "\(preset.name)")
        }
        #expect(!DNSResolverPreset.all.contains { $0.name == "Mullvad" }, "Mullvad ended its public encrypted DNS")
    }

    @Test func theConnectionGoesToTheAddressAndTLSChecksTheName() {
        #expect(DNSBootstrap.target(host: "dns.example", addresses: ["192.0.2.1"]) == ("192.0.2.1", "dns.example"))
        #expect(DNSBootstrap.target(host: "dns.example", addresses: []) == ("dns.example", nil))
        #expect(DNSBootstrap.target(host: "192.0.2.1", addresses: ["192.0.2.2"]) == ("192.0.2.1", nil))
    }

    @Test func theDoHRequestNamesTheServerAndCarriesTheQuery() throws {
        let url = try #require(URL(string: "https://dns.example:8443/dns-query?x=1"))
        let message = try #require(DoHByAddress.request(url: url, body: Data([1, 2, 3])))
        let text = String(decoding: message, as: UTF8.self)
        #expect(text.hasPrefix("POST /dns-query?x=1 HTTP/1.1\r\nHost: dns.example:8443\r\n"))
        #expect(text.contains("Content-Length: 3\r\n") && message.suffix(3) == Data([1, 2, 3]))
        let plain = try #require(DoHByAddress.request(url: URL(string: "https://dns.example/dns-query")!, body: Data()))
        #expect(String(decoding: plain, as: UTF8.self).contains("Host: dns.example\r\n"))
    }

    @Test func aDoHReplyIsReadByLengthByChunksOrToTheEnd() {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
        let byLength = Data((head + "Content-Length: 3\r\n\r\n").utf8) + Data([7, 8, 9])
        #expect(DoHByAddress.parse(byLength, closed: false) == .body(Data([7, 8, 9])))
        #expect(DoHByAddress.parse(byLength.dropLast(), closed: false) == .incomplete)
        #expect(DoHByAddress.parse(Data(byLength.dropLast()), closed: true) == .failed("reply cut short"))
        let chunked = Data((head + "Transfer-Encoding: chunked\r\n\r\n2\r\n").utf8) + Data([1, 2])
            + Data("\r\n1\r\n".utf8) + Data([3]) + Data("\r\n0\r\n\r\n".utf8)
        #expect(DoHByAddress.parse(chunked, closed: false) == .body(Data([1, 2, 3])))
        let toTheEnd = Data((head + "\r\n").utf8) + Data([5])
        #expect(DoHByAddress.parse(toTheEnd, closed: false) == .incomplete)
        #expect(DoHByAddress.parse(toTheEnd, closed: true) == .body(Data([5])))
        #expect(DoHByAddress.parse(Data("HTTP/1.1 403 Forbidden\r\n\r\n".utf8), closed: true) == .failed("HTTP status 403"))
        #expect(DoHByAddress.parse(Data("SSH-2.0\r\n\r\n".utf8), closed: true) == .failed("not an HTTP reply"))
    }

    @Test func aHostileReplyIsRefusedWithoutTrapping() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        #expect(DoHByAddress.parse(Data((head + "7fffffffffffffff\r\nabc").utf8), closed: false) == .failed("bad chunk"))
        #expect(DoHByAddress.parse(Data((head + "2\r\nabXX0\r\n\r\n").utf8), closed: false) == .failed("bad chunk"))
        #expect(DoHByAddress.parse(Data("HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc".utf8), closed: false) == .failed("bad content length"))
        let interim = Data("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n".utf8) + Data([9])
        #expect(DoHByAddress.parse(interim, closed: false) == .body(Data([9])))
    }

    @Test func eachAddressIsTriedUntilOneAnswers() async throws {
        let tried = Tried()
        let reply = try await NetworkDNSQueryTransport.atEachAddress(["192.0.2.1", "192.0.2.2", "192.0.2.3"]) { at in
            tried.add(at)
            guard at == ["192.0.2.2"] else { throw DNSQueryTransportError.timedOut }
            return Data([1])
        }
        #expect(reply == Data([1]) && tried.all == [["192.0.2.1"], ["192.0.2.2"]])
        _ = try await NetworkDNSQueryTransport.atEachAddress([]) { at in tried.add(at); return Data() }
        #expect(tried.all.last == [])
    }

    private func silentListener() throws -> (fd: Int32, port: UInt16) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ready = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, length) == 0 && listen(fd, 8) == 0 && getsockname(fd, $0, &length) == 0
            }
        }
        try #require(ready)
        return (fd, UInt16(bigEndian: address.sin_port))
    }

    @Test func aSilentServerIsGivenUpAfterTheConnectLimit() async throws {
        let silent = try silentListener()
        defer { close(silent.fd) }
        let url = try #require(URL(string: "https://dns.example:\(silent.port)/dns-query")), query = Data([0, 1, 1, 0])
        let transport = NetworkDNSQueryTransport(dotTimeout: 90)
        let start = ContinuousClock.now
        await #expect(throws: DNSQueryTransportError.timedOut) {
            _ = try await DoHByAddress.send(query, url: url, addresses: ["127.0.0.1"], timeout: 90, connectLimit: 0.3)
        }
        await #expect(throws: DNSQueryTransportError.timedOut) {
            _ = try await transport.sendDoT(query, host: "dns.example", port: silent.port, addresses: ["127.0.0.1"], connectLimit: 0.3)
        }
        #expect(ContinuousClock.now - start < .seconds(60), "0.3 s each, not 90 s; a busy machine takes longer")
    }

    @Test func onlyAServerWithSeveralAddressesHasAConnectLimit() throws {
        let transport = NetworkDNSQueryTransport(connectTimeout: 2)
        #expect(transport.connectLimit(for: try #require(DNSUpstream.parse("https://dns.quad9.net/dns-query"))) == 2)
        #expect(transport.connectLimit(for: try #require(DNSUpstream.parse("https://dns.example/dns-query 192.0.2.1"))) == .infinity)
        #expect(transport.connectLimit(for: try #require(DNSUpstream.parse("https://dns.example/dns-query"))) == .infinity)
    }

    @Test func aServerWithBackupsIsWaitedForLessThanTheOnlyOne() throws {
        let transport = NetworkDNSQueryTransport()
        #expect(transport.dohLimit(for: try #require(DNSUpstream.parse("https://1.1.1.1/dns-query"))) == 5)
        #expect(transport.dohLimit(for: try #require(DNSUpstream.parse("https://dns.example/dns-query"))) == 10)
        #expect(NetworkDNSQueryTransport(dohTimeout: 4).dohLimit(for: try #require(DNSUpstream.parse("https://1.1.1.1/dns-query"))) == 4)
    }

    @Test func aServerThatDoesNotAnswerIsAskedOnce() async throws {
        let silent = try silentListener()
        defer { close(silent.fd) }
        let transport = NetworkDNSQueryTransport(session: URLSession(configuration: .ephemeral))
        await #expect(throws: DNSQueryTransportError.timedOut) {
            _ = try await transport.sendDoH(Data([0, 1, 1, 0]), urlString: "https://127.0.0.1:\(silent.port)/dns-query", timeout: 1)
        }
    }

    private final class Tried: @unchecked Sendable {
        private let lock = NSLock()
        private var list: [[String]] = []
        var all: [[String]] { lock.withLock { list } }
        func add(_ at: [String]) { lock.withLock { list.append(at) } }
    }

    @Test func macOSIsGivenTheAddressesOfANamedServer() {
        #expect(EncryptedDNS.parse("https://dns.quad9.net/dns-query") == .https(url: URL(string: "https://dns.quad9.net/dns-query")!,
                                                                                  servers: ["9.9.9.9", "149.112.112.112"]))
        #expect(EncryptedDNS.parse("https://dns.example/dns-query 192.0.2.1") == .https(url: URL(string: "https://dns.example/dns-query")!,
                                                                                        servers: ["192.0.2.1"]))
        #expect(EncryptedDNS.parse("dns.google:853") == .tls(name: "dns.google", servers: ["8.8.8.8", "8.8.4.4"]))
    }

    @Test func aRealServerAnswersByAddressAndAWrongNameIsRefused() async throws {
        guard ProcessInfo.processInfo.environment["ENGF_NETWORK_TESTS"] == "1" else { return }
        let query = Data([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7] + Array("example".utf8) + [3] + Array("com".utf8) + [0, 0, 1, 0, 1])
        let reply = try await DoHByAddress.send(query, url: URL(string: "https://dns.quad9.net/dns-query")!, addresses: ["9.9.9.9"],
                                                timeout: 8, interfaceType: .wifi)
        #expect(reply.count > 12 && reply.prefix(2) == query.prefix(2))
        await #expect(throws: (any Error).self) {
            _ = try await DoHByAddress.send(query, url: URL(string: "https://dns.google/dns-query")!, addresses: ["9.9.9.9"],
                                            timeout: 8, interfaceType: .wifi)
        }
    }

    @Test func domainAndApplicationLinesTakeAddressesToo() throws {
        var settings = DNSProxySettings()
        settings.domainResolvers = ["corp.example https://dns.example/dns-query 192.0.2.1"]
        settings.applicationResolvers = ["com.example.app resolver.example:853 192.0.2.2"]
        #expect(settings.upstreamsByDomain.first?.set.upstreams.first?.addresses == ["192.0.2.1"])
        #expect(settings.upstreamsByApplication["com.example.app"]?.upstreams.first?.addresses == ["192.0.2.2"])
    }
}
