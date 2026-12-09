import Foundation
import Testing
@testable import ENGFCore

@Suite("Unknown server address") struct UnknownAddressTests {
    private let app = AppIdentity(name: "Stocks", bundleID: "com.example.stocks", path: "/Applications/Stocks.app/Contents/MacOS/Stocks", signing: .apple)

    private func alert(host: String? = nil, ip: String) -> PendingAlert {
        PendingAlert(app: app, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .quic))
    }

    @Test(arguments: ["::", "0.0.0.0"]) func unspecifiedAddressIsUnknown(ip: String) {
        let endpoint = alert(ip: ip).endpoint
        #expect(endpoint.isAddressUnknown)
        #expect(endpoint.serverTitle == "an unknown server")
        #expect(endpoint.ruleServer == nil)
    }

    @Test func realAddressAndHostNameStayUsable() {
        let byAddress = alert(ip: "203.0.113.5").endpoint
        #expect(!byAddress.isAddressUnknown)
        #expect(byAddress.serverTitle == "203.0.113.5")
        #expect(byAddress.ruleServer == CIDR("203.0.113.5").map { .cidr($0) })
        let named = alert(host: "stocks.example.com", ip: "::").endpoint
        #expect(named.serverTitle == "stocks.example.com")
        #expect(named.ruleServer == .host("stocks.example.com"))
    }

    @Test(arguments: [AlertDecision.ServerScope.host, .domain])
    func answerWithoutServerMakesNoRule(scope: AlertDecision.ServerScope) {
        let unknown = alert(ip: "::")
        let decision = AlertDecision(action: .allow, serverScope: scope, remember: .forever)
        #expect(decision.makeRule(for: unknown, groupID: UUID()) == nil)
        #expect(decision.summary(for: unknown) == "Your choice applies to Stocks → an unknown server, on UDP port 443, for this connection only.")
    }

    @Test func anyServerStaysAnExplicitChoice() {
        let decision = AlertDecision(action: .deny, serverScope: .any, remember: .forever)
        #expect(decision.makeRule(for: alert(ip: "::"), groupID: UUID())?.condition.server == .any)
    }

    @Test(arguments: ["::", "0.0.0.0"]) func reverseLookupIsSkipped(ip: String) async {
        #expect(await ReverseDNS.lookup(ip: ip) == nil)
    }
}
