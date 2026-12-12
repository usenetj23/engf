import Foundation
import Testing
@testable import ENGFCore

@Suite struct UnsupportedServerTests {
    private func decode(_ json: String) throws -> ServerMatcher {
        try JSONDecoder().decode(ServerMatcher.self, from: Data(json.utf8))
    }

    @Test func unknownNetworkScopeDecodesAndRoundTrips() throws {
        let matcher = try decode(#"{"kind":"network","value":"someFutureScope"}"#)
        #expect(matcher == .unsupported(kind: "network", value: "someFutureScope"))
        let again = try decode(String(decoding: try JSONEncoder().encode(matcher), as: UTF8.self))
        #expect(again == matcher)
    }

    @Test func unknownKindWithoutValueDecodes() throws {
        #expect(try decode(#"{"kind":"future"}"#) == .unsupported(kind: "future", value: nil))
    }

    @Test func unsupportedServerNeverMatches() throws {
        let rule = Rule(action: .allow, condition: RuleCondition(server: .unsupported(kind: "network", value: "someFutureScope"),
                                                                 direction: .incoming),
                        createdAt: Date(), groupID: UUID())
        #expect(!RuleValidator.validate(rule).isEmpty)
        let data = try JSONEncoder().encode([rule])
        #expect(try JSONDecoder().decode([Rule].self, from: data).first?.condition.server == rule.condition.server)
    }
}
