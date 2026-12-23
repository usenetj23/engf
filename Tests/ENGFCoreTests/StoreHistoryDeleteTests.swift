import Foundation
import Testing
@testable import ENGFCore

@Suite("Remove from history") struct StoreHistoryDeleteTests {
    private static func connection(_ host: String) -> Connection {
        let base = StoreTests.fixtures().flow
        return Connection(app: base.app, endpoint: Endpoint(host: host, ip: "203.0.113.7", port: 443, transport: .tcp), firstSeen: Fx.t0, verdict: base.verdict)
    }

    @Test func removesOnlyTheChosenConnectionsAndTheirFlowTraffic() async throws {
        let store = try Store(location: .memory)
        let all = ["a.example", "quote\"d.example", "back\\slash.example", "com,ma.example", "kept.example"].map(Self.connection)
        try await store.save(connections: all)
        let rows = all.flatMap { c in (0..<3).map { FlowTraffic.Row(resolution: .minute, start: $0 * 60, flow: FlowTraffic.key(c.id), received: 1, sent: 2, opened: 1) } }
        try await store.save(flowRows: rows)

        let gone = Array(all.prefix(4))
        try await store.deleteHistory(of: gone)

        let left = try await store.loadSnapshot().connections
        #expect(left.map(\.id) == [all[4].id])
        let flows = Set(try await store.flowRows().map(\.flow))
        #expect(flows == [FlowTraffic.key(all[4].id)])
    }

    @Test func removingNothingChangesNothing() async throws {
        let store = try Store(location: .memory)
        let kept = Self.connection("kept.example")
        try await store.save(connections: [kept])
        try await store.deleteHistory(of: [])
        #expect(try await store.connectionCount() == 1)
    }
}
