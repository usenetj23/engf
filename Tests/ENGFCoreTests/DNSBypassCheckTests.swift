import Foundation
import Testing
@testable import ENGFCore

struct DNSBypassCheckTests {
    private func query(_ name: String, type: DNSRecordType) throws -> Data {
        let packet = try DNSPacket(id: 7, flags: 0x0100, questions: [DNSQuestion(name: name, type: type)])
        return Data(packet.bytes())
    }

    @Test func theProxyAnswersItsOwnCheckNameAndAsksNobody() async throws {
        let engine = DNSProxyEngine(transport: NoUpstream())
        let name = DNSCheck.name(token: "abc")
        let reply = await engine.resolve(try query(name, type: .a), originalHost: "192.0.2.1", originalPort: 53)
        let answer = try #require(reply.flatMap(DNSMessage.answers(in:)))
        #expect(answer.addresses == [DNSCheck.address])
        let other = await engine.resolve(try query("x" + DNSCheck.suffix, type: .a), originalHost: "192.0.2.1", originalPort: 53)
        #expect(other == nil)
    }
}

private struct NoUpstream: DNSQueryTransport {
    struct Silent: Error {}
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data { throw Silent() }
}
