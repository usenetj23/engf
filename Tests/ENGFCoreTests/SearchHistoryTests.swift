import Foundation
import Testing
@testable import ENGFCore

@Suite("Search over the history") struct SearchHistoryTests {
    private typealias Seeded = RuleIndexFixture.Seeded
    private static let extra = ["network:lan", "network:internet", "-network:loopback", "interface:en0", "interface:wi-fi", "state:live",
                                "state:closed", "-state:blocked", "user:me", "user:system", "rule:kraków", "list:trackers", "-list:known"]

    private static func reference(_ list: ConnectionList, _ query: ConnectionQuery, _ context: ConnectionQuery.Context) -> [String] {
        list.narrowed { query.matches($0, in: context) }.map(\.id)
    }

    private static func changed(_ connection: Connection, _ r: inout Seeded) -> Connection {
        var c = connection
        switch r.pick(4) {
        case 0: c.state = [.established, .closed, .blocked, .datagram][r.pick(4)]
        case 1: c.isLive.toggle()
        case 2: c.endpoint.host = r.pick(2) == 0 ? nil : "late.example.com"
        default: c.app.userID = [nil, getuid(), 0, 501][r.pick(4)]
        }
        return c
    }

    @Test func findsWhatEachConnectionOnItsOwnWouldFind() {
        var r = Seeded(state: 7)
        let history = SearchHistory()
        var entries = (0..<400).map { _ in ConnectionList.Entry(SearchCoreTests.connection(&r)) }
        var resolved = ["10.1.2.3": "edge.cdn.Example.com"]
        var ruleName = "Block Kraków"
        var compared = 0, found = 0
        for round in 0..<600 {
            if round % 50 == 0 {
                for _ in 0..<40 {
                    let i = r.pick(entries.count)
                    entries[i] = ConnectionList.Entry(Self.changed(entries[i].connection, &r))
                }
                entries.removeFirst(10)
                entries += (0..<10).map { _ in ConnectionList.Entry(SearchCoreTests.connection(&r)) }
            }
            if round % 7 == 0 {
                resolved["nonsense"] = r.pick(2) == 0 ? "" : "kraków.example"
                resolved["203.0.113.24"] = "Named.Example."
                resolved["2001:db8::1"] = "late\(round).example.org"
                resolved["10.1.2.3"] = r.pick(2) == 0 ? "edge.cdn.Example.com" : "kraków.cdn.example"
            }
            if round % 11 == 0 { ruleName = ["Block Kraków", "Allow Mail", "Kraków again"][r.pick(3)] }
            let list = ConnectionList(entries: entries[...])
            if round % 50 == 0 { history.keep(only: list) }
            let text = r.pick(5) == 0 ? Self.extra[r.pick(Self.extra.count)] : SearchCoreTests.text(&r)
            let query = ConnectionQuery.parse(text)
            let context = ConnectionQuery.Context(showLocations: r.pick(4) != 0, searchesInterface: r.pick(2) == 0,
                                                  ruleNames: [SearchCoreTests.ruleID: ruleName], listNames: [SearchCoreTests.listID: "Known Trackers"],
                                                  resolvedHosts: resolved)
            let expected = Self.reference(list, query, context)
            let actual = history.narrowed(list, by: query, in: context).map(\.id)
            if actual != expected { Issue.record("round \(round) \(text.debugDescription): \(actual.count) found, \(expected.count) expected"); return }
            compared += 1
            found += expected.isEmpty || expected.count == list.count ? 0 : 1
        }
        #expect(compared == 600 && found > 100, "\(found)")
    }

    @Test func forgetsConnectionsNoLongerRecorded() {
        var r = Seeded(state: 3)
        let history = SearchHistory()
        let all = ConnectionList((0..<3_000).map { i in
            var c = SearchCoreTests.connection(&r)
            c.id = "c\(i)"
            return c
        })
        _ = history.narrowed(all, by: ConnectionQuery.parse("x"), in: .init())
        #expect(history.count == 3_000)
        let few = all[0..<100]
        history.keep(only: few)
        #expect(history.count == 100)
        history.keep(only: few)
        #expect(history.count == 100)
        history.keep(only: all, now: .now + .seconds(61))
        #expect(history.count == 0)
        _ = history.narrowed(all, by: ConnectionQuery.parse("x"), in: .init())
        history.removeAll()
        #expect(history.count == 0)
    }
}
