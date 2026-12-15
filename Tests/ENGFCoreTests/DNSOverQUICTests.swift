import Foundation
import Testing
@testable import ENGFCore

@Suite("DNS over QUIC") struct DNSOverQUICTests {
    @Test func quicAddressesParseWithTheDefaultPort() {
        #expect(DNSUpstream.parse("quic://dns.example")?.kind == .doq(host: "dns.example", port: 853))
        #expect(DNSUpstream.parse("QUIC://dns.example:8853")?.kind == .doq(host: "dns.example", port: 8853))
    }

    @Test func badQuicAddressesAreRefused() {
        for text in ["quic://", "quic://dns.example:0", "quic://dns.example:x", "quic://a:1:2", "quic://bad host"] {
            #expect(DNSUpstream.parse(text) == nil, "\(text)")
        }
    }

    @Test func theLogAndDescriptionNameTheTransport() throws {
        let upstream = try #require(DNSUpstream.parse("quic://dns.example"))
        #expect(upstream.description == "DoQ dns.example" && upstream.logName == "DoQ dns.example")
        #expect(DNSUpstream.parse("quic://dns.example:8853")?.logName == "DoQ dns.example:8853")
    }

    @Test func macOSOwnEncryptedDNSDoesNotTakeQuic() {
        #expect(EncryptedDNS.parse("quic://dns.example") == nil)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_NETWORK_TESTS"] == "1", "Set ENGF_NETWORK_TESTS=1 to query a real resolver"))
    func aRealResolverAnswersAndTheIDComesBack() async throws {
        let upstream = try #require(DNSUpstream.parse("quic://" + (ProcessInfo.processInfo.environment["ENGF_DOQ_HOST"] ?? "dns.adguard-dns.com")))
        var query = Data([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        for label in ["example", "com"] { query.append(UInt8(label.utf8.count)); query.append(contentsOf: label.utf8) }
        query.append(contentsOf: [0, 0, 1, 0, 1])
        let reply = try await NetworkDNSQueryTransport().send(query, to: upstream)
        #expect(reply.prefix(2) == Data([0x12, 0x34]))
    }
}
