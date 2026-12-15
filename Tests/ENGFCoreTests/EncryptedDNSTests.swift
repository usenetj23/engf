import Foundation
import Testing
@testable import ENGFCore

@Suite("Encrypted DNS for the system") struct EncryptedDNSTests {
    @Test func takesHTTPSAndTLSOnly() throws {
        let url = try #require(URL(string: "https://cloudflare-dns.com/dns-query"))
        #expect(EncryptedDNS.parse(url.absoluteString) == .https(url: url, servers: []))
        #expect(EncryptedDNS.parse("dns.quad9.net:853") == .tls(name: "dns.quad9.net", servers: ["9.9.9.9", "149.112.112.112"]))
        #expect(EncryptedDNS.parse("9.9.9.9:853") == .tls(name: "9.9.9.9", servers: ["9.9.9.9"]))
        for plain in ["1.1.1.1", "dns.quad9.net", "dns.quad9.net:53", "http://example.com/dns-query", "", "two words"] {
            #expect(EncryptedDNS.parse(plain) == nil)
        }
    }
}
