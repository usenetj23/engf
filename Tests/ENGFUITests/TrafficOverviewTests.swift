import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Traffic overview") struct TrafficOverviewTests {
    @Test func trendsAreReadable() {
        func text(_ now: Double, _ before: Double) -> String { StatTrend(now, before: before, period: "previous hour").text }
        #expect(text(150, 100) == "+50% vs previous hour")
        #expect(text(50, 100) == "\u{2212}50% vs previous hour")
        #expect(text(1_200, 100) == "12 times vs previous hour")
        #expect(text(100.2, 100) == "Same as previous hour" && text(0, 0) == "Same as previous hour")
        #expect(text(5, 0) == "From none vs previous hour")
    }

    @Test func aLongConnectionCountsOnlyWhatItMovedInTheRange() {
        let model = T.model(), now = Date()
        var long = T.flow(T.browser, host: "old.example", ip: "203.0.113.8", sent: 9_000)
        long.firstSeen = now.addingTimeInterval(-5 * 86_400)
        long.bytesReceived = 50_000
        var new = T.flow(T.slack, host: "new.example", ip: "203.0.113.9", sent: 70)
        new.firstSeen = now
        #expect(model.counted([long, new], in: .h24) == [long, new], "Without a record by connection nothing is known")
        model.flowTrafficSince = now.addingTimeInterval(-2 * 86_400)
        model.flowTraffic.record([(long.id, 300, 20)], at: now)
        let counted = model.counted([long, new], in: .h24)
        #expect(counted[0].bytesReceived == 300 && counted[0].bytesSent == 20 && counted[1] == new)
    }

    @Test func aReopenedConnectionCountsOnlyTheOpeningsOfTheRange() {
        let model = T.model(), now = Date()
        var long = T.flow(T.browser, host: "old.example", ip: "203.0.113.8", sent: 9_000)
        long.firstSeen = now.addingTimeInterval(-5 * 86_400)
        long.connectionCount = 900
        model.flowTrafficSince = now.addingTimeInterval(-2 * 86_400)
        model.flowTraffic.record([], opened: [long.id: 7], at: now)
        #expect(model.counted([long], in: .h24)[0].connectionCount == 900, "Not counted from the start of the range yet")
        model.flowCountsSince = now.addingTimeInterval(-2 * 86_400)
        #expect(model.counted([long], in: .h24)[0].connectionCount == 7)
        model.flowTraffic.removeAll()
        #expect(model.counted([long], in: .h24)[0].connectionCount == 1, "Seen in the range, so once at least")
    }

    @Test func theFlowDiagramPutsServersOfASiteTogether() {
        var lan = T.flow(T.slack, host: "", ip: "192.168.1.20", sent: 40)
        lan.endpoint.host = nil
        let data = GraphData(ConnectionSums([T.flow(T.browser, host: "a.page.example", ip: "203.0.113.8", cc: "DE", country: "Germany", sent: 100),
                              T.flow(T.browser, host: "b.page.example", ip: "203.0.113.9", cc: "DE", country: "Germany", sent: 50), lan]))
        let diagram = FlowDiagram(data, middle: .country) { _ in nil }
        func titles(_ column: Int) -> [String] { diagram.layout.nodes.filter { $0.column == column }.map { diagram.entry($0).title } }
        #expect(titles(0) == [T.browser.name, T.slack.name])
        #expect(titles(1) == ["Germany", "Local Network"])
        #expect(titles(2) == ["page.example", "192.168.1.20"])
        #expect(diagram.total == data.hosts.values.reduce(0) { $0 + $1.total.bytes })
    }
}
