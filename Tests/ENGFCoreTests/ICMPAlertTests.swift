import Foundation
import Testing
@testable import ENGFCore

@Suite("Alert about ICMP") struct ICMPAlertTests {
    private let alert = PendingAlert(app: AppIdentity(name: "ping", path: "/sbin/ping", signing: .apple),
                                     endpoint: Endpoint(host: nil, ip: "192.0.2.1", port: 0, transport: .icmp),
                                     direction: .outgoing, pid: 1)

    @Test func theRuleIsForTheProtocolAndIsValid() throws {
        let rule = try #require(AlertDecision.quick(.allow).makeRule(for: alert, groupID: UUID()))

        #expect(rule.condition.port == .any)
        #expect(rule.condition.transport == .icmp)
        #expect(RuleValidator.validate(rule).isEmpty)
        #expect(AlertDecision.quick(.allow).summary(for: alert).contains("over ICMP"))
    }

    @Test func anyPortStillMeansAnyProtocol() throws {
        let rule = try #require(AlertDecision(action: .deny, portScope: .any).makeRule(for: alert, groupID: UUID()))

        #expect(rule.condition.transport == .any)
    }
}
