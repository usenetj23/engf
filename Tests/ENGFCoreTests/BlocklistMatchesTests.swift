import Foundation
import Testing
@testable import ENGFCore

@Suite("Recorded connections on a list") struct BlocklistMatchesTests {
    typealias F = Fx

    private func connection(_ host: String?, ip: String = "203.0.113.1", app: AppIdentity = F.slack, direction: TrafficDirection = .outgoing,
                            action: RuleAction = .allow) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp), direction: direction, firstSeen: F.t0,
                   verdict: Verdict(action: action, source: .modeDefault(.silentAllow), reason: ""))
    }

    @Test func aListThatIsOffNamesWhatItWouldMeet() throws {
        var list = F.blocklist(["*.tracker.example", "198.51.100.0/24"])
        list.status = .off
        let found = try #require(BlocklistMatches.find(list, in: [
            connection("ads.tracker.example", action: .deny), connection("good.example"), connection(nil, ip: "198.51.100.7"),
            connection("ads.tracker.example", direction: .incoming),
        ]))
        #expect(found.checked == 3 && found.total == 2 && found.apps.map(\.name) == ["Slack"])
        #expect(Set(found.apps[0].examples.map(\.entry)) == ["*.tracker.example", "198.51.100.0/24"])
        #expect(Set(found.apps[0].examples.map(\.action)) == [.allow, .deny])
    }

    @Test func aListForBrowsersNamesOnlyTheirs() throws {
        var list = F.blocklist(["*.tracker.example"])
        list.scope = .browsersOnly
        let found = try #require(BlocklistMatches.find(list, in: [connection("a.tracker.example"), connection("b.tracker.example", app: F.safari)]))
        #expect(found.apps.map(\.name) == ["Safari"])
    }
}
