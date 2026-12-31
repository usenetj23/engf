import Foundation
import Testing
@testable import ENGFCore

private struct AliasUpstream: DNSQueryTransport {
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        let target: [UInt8] = [7] + Array("tracker".utf8) + [7] + Array("example".utf8) + [0]
        var reply = Array(query)
        reply[2] = 0x81; reply[3] = 0x80; reply[7] = 2
        reply += [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(target.count)] + target
        reply += target + [0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]
        return Data(reply)
    }
}

private func query(_ name: String) -> Data {
    var bytes: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") { bytes.append(UInt8(label.utf8.count)); bytes.append(contentsOf: label.utf8) }
    return Data(bytes + [0, 0, 1, 0, 1])
}

@Suite("DNS alias scope") struct DNSAliasScopeTests {
    private static let networkServer = "192.0.2.1"
    private static let curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.curl"))
    private static let resolver = AppIdentity(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder",
                                              signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.mDNSResponder"))

    private func scope(_ settings: DNSProxySettings, name: String = "metrics.shop.example", server: String = networkServer, port: UInt16 = 53,
                       application: String = "com.apple.curl", asker: AppIdentity? = curl) async throws -> (DNSLookupFlow.AliasScope, Data) {
        let engine = DNSProxyEngine(transport: AliasUpstream())
        engine.update(settings)
        let answer = try #require(await engine.answer(query(name), originalHost: server, originalPort: port, application: application))
        let scope = DNSLookupFlow.aliasScope(source: answer.source, server: server, port: port,
                                             systemServers: [Self.networkServer, "fe80::1%en0"]) { asker }
        return (scope, answer.reply)
    }

    @Test func anAnswerOfTheChosenServerCountsForEveryProgramWhoeverAsked() async throws {
        let settings = DNSProxySettings(upstream: "198.51.100.1", domainResolvers: ["corp.example 203.0.113.7"])
        #expect(try await scope(settings).0 == .everyone)
        #expect(try await scope(settings, name: "www.corp.example").0 == .everyone)
        #expect(try await scope(settings, server: "198.51.100.66", asker: nil).0 == .everyone)
    }

    @Test func anAnswerOfTheNetworksServerCountsForEveryProgram() async throws {
        #expect(try await scope(DNSProxySettings()).0 == .everyone)
        for same in ["fe80::1%en0", "fe80::1", "FE80:0::1%en0"] { #expect(try await scope(DNSProxySettings(), server: same).0 == .everyone) }
        for other in ["fe80::1%en1", "fe80::1%lo0"] { #expect(try await scope(DNSProxySettings(), server: other).0 == .program(Self.curl.id)) }
        #expect(try await scope(DNSProxySettings(upstream: "198.51.100.1", networkDNSUntil: .distantFuture)).0 == .everyone)
    }

    @Test func anAnswerOfAProgramsOwnServerCountsForThatProgramAlone() async throws {
        #expect(try await scope(DNSProxySettings(), server: "198.51.100.66").0 == .program(Self.curl.id))
        #expect(try await scope(DNSProxySettings(), port: 5353).0 == .program(Self.curl.id))
        #expect(try await scope(DNSProxySettings(), server: "198.51.100.66", asker: Self.resolver).0 == .everyone)
        #expect(try await scope(DNSProxySettings(), server: "198.51.100.66", asker: nil).0 == .nobody)
        let unreadable = AppIdentity(name: "", path: "", signing: CodeSigning(kind: .unsigned))
        #expect(try await scope(DNSProxySettings(), server: "198.51.100.66", asker: unreadable).0 == .nobody)
        let own = DNSProxySettings(upstream: "198.51.100.1", applicationResolvers: ["com.apple.curl 203.0.113.9"])
        #expect(try await scope(own).0 == .program(Self.curl.id))
        #expect(try await scope(own, asker: Self.resolver).0 == .nobody)
    }

    @Test func anAliasFromALookupNamedAsOneProgramIsKnownForAnother() async throws {
        let (scope, reply) = try await scope(DNSProxySettings(upstream: "198.51.100.1"))
        #expect(scope == .everyone)
        var names = HostNameCache()
        names.record(aliases: DNSMessage.aliases(in: reply), of: "metrics.shop.example", scope: nil)
        for program in [Self.curl.id, "org.example.browser"] {
            #expect(names.aliases(of: "metrics.shop.example", scope: program) == ["tracker.example"])
        }
    }
}
