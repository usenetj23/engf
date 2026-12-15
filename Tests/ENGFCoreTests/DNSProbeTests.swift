import Foundation
import Testing
@testable import ENGFCore

private struct Reply: DNSQueryTransport {
    var result: Result<Data, DNSQueryTransportError>
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data { try result.get() }
}

@Suite("DNS probe") struct DNSProbeTests {
    func probe(_ result: Result<Data, DNSQueryTransportError>) -> DNSProbe { DNSProbe(transport: Reply(result: result)) }

    @Test func aReplyShowsItsCode() async {
        let answered = Data([0x45, 0x47, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
        let missing = Data([0x45, 0x47, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0])
        guard case .replied(let code, _) = await probe(.success(answered)).test(line: "corp.example 10.0.0.53") else { Issue.record("no reply"); return }
        #expect(code == 0)
        guard case .replied(let code2, _) = await probe(.success(missing)).test(line: "corp.example 10.0.0.53") else { Issue.record("no reply"); return }
        #expect(code2 == 3)
    }

    @Test func aFailureIsDescribedWithoutTheAddress() async {
        let outcome = await probe(.failure(.timedOut)).test(line: "corp.example 10.0.0.53")
        #expect(outcome == .noReply("no reply in time"))
    }

    @Test func aReplyWithAnotherIdentifierIsRefused() async {
        let outcome = await probe(.success(Data([0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]))).test(line: "corp.example 10.0.0.53")
        #expect(outcome == .noReply("not an answer to the question"))
    }

    @Test func linesThatAreNotLinesAreNotSent() async {
        for line in ["", "corp.example", "bad_name! 10.0.0.53", "corp.example http://plain.example"] {
            #expect(await probe(.failure(.timedOut)).test(line: line) == .notALine, "\(line)")
        }
    }

    @Test func theQuestionNamesTheDomain() {
        let q = DNSProbe.query(for: "corp.example")
        #expect(DNSMessage.query(in: q)?.name == "corp.example")
    }
}
