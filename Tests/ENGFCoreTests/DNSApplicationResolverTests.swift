import Foundation
import Testing
@testable import ENGFCore

@Suite("Resolver per application") struct DNSApplicationResolverTests {
    @Test func readsTheLinesThatNameAUsableResolver() {
        let settings = DNSProxySettings(applicationResolvers: ["Org.Example.App https://dns.example/dns-query",
                                                              "org.example.other 9.9.9.9", "nonsense", "x http://plain.example"])
        #expect(Set(settings.upstreamsByApplication.keys) == ["org.example.app", "org.example.other"])
    }

    @Test func survivesBeingSentToTheFilter() throws {
        let settings = DNSProxySettings(applicationResolvers: ["org.example.app 9.9.9.9"])
        let data = try #require(settings.encoded())
        #expect(DNSProxySettings(data: data) == settings)
    }
}
