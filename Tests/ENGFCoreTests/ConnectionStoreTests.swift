import Foundation
import Testing
@testable import ENGFCore

@Suite("Connection store") struct ConnectionStoreTests {
    private static func flow(_ host: String, at seconds: Double = 0) -> Connection {
        Connection(app: Fx.slack, endpoint: Endpoint(host: host, ip: "203.0.113.1", port: 443, transport: .tcp),
                   lastSeen: Fx.t0.addingTimeInterval(seconds), verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private static func filled(_ count: Int) -> ConnectionStore {
        let store = ConnectionStore()
        for i in 0..<count { let c = flow("h\(i).example", at: Double(i)); store[c.id] = c }
        return store
    }

    @Test func listsLatestFirstAndOnlyWhenSomethingChanged() throws {
        let store = Self.filled(40), list = try #require(store.refreshedList())
        #expect(list.map(\.endpoint.host) == (0..<40).reversed().map { "h\($0).example" })
        #expect(store.refreshedList() == nil && store.count == 40 && Set(store.values.map(\.id)) == Set(list.map(\.id)))
        let oldest = list[39].id
        store[oldest]?.lastSeen = Fx.t0.addingTimeInterval(99)
        #expect(store.changed.map(\.id) == [oldest])
        #expect(try #require(store.refreshedList()).first?.id == oldest)
        #expect(store[oldest]?.endpoint.host == "h0.example" && store["missing"] == nil)
    }

    @Test func aListStaysAsItWas() throws {
        let store = Self.filled(40), list = try #require(store.refreshedList()), before = Array(list)
        for c in before.prefix(20) { store[c.id]?.bytesSent = 7 }
        for c in before.suffix(10) { store[c.id] = nil }
        let added = Self.flow("new.example", at: 500)
        store[added.id] = added
        #expect(Array(list) == before)
        let next = try #require(store.refreshedList())
        #expect(next.count == 31 && next[0] == added && next[1].bytesSent == 7 && Array(list) == before)
        store.removeAll()
        #expect(store.isEmpty && store.values.map(\.id).isEmpty && next.count == 31)
        #expect(try #require(store.refreshedList()).isEmpty)
        store[added.id] = added
        #expect(try #require(store.refreshedList()).map(\.id) == [added.id])
    }

    @Test func cutsAndNarrowsWithoutLosingTheOrder() throws {
        let list = try #require(Self.filled(40).refreshedList())
        let even = list[10..<30].narrowed { Int($0.lastSeen.timeIntervalSince(Fx.t0)).isMultiple(of: 2) }
        #expect(even.startIndex == 0 && even.map(\.id) == list[10..<30].filter { Int($0.lastSeen.timeIntervalSince(Fx.t0)).isMultiple(of: 2) }.map(\.id))
        #expect(ConnectionList(Array(list)) == list && ConnectionList().isEmpty && list[10..<30].count == 20)
    }

    private static func storage(_ text: String) -> UnsafeRawPointer? {
        var text = text
        return text.withUTF8 { UnsafeRawPointer($0.baseAddress) }
    }

    @Test func connectionsOfOneAppShareItsIdentity() throws {
        let decoder = JSONDecoder(), encoder = JSONEncoder()
        let a = try decoder.decode(Connection.self, from: encoder.encode(Self.flow("a.example")))
        let b = try decoder.decode(Connection.self, from: encoder.encode(Self.flow("b.example")))
        #expect(Self.storage(a.app.path) != Self.storage(b.app.path))
        let store = ConnectionStore()
        store[a.id] = a
        store[b.id] = b
        let sa = try #require(store[a.id]), sb = try #require(store[b.id])
        #expect(sa == a && sb == b)
        #expect(Self.storage(sa.app.path) == Self.storage(sb.app.path) && sa.app.isShared(with: sb.app))
        #expect(Self.storage(sa.verdict.reason) == Self.storage(sb.verdict.reason) || sa.verdict.reason.utf8.count <= 15)
    }

    @Test func aChangedIdentityIsKeptAsItIs() throws {
        let store = ConnectionStore()
        let first = Self.flow("a.example")
        var renamed = Self.flow("b.example")
        renamed.app.name = "Slack Renamed"
        store[first.id] = first
        store[renamed.id] = renamed
        #expect(store[first.id]?.app.name == first.app.name && store[renamed.id]?.app.name == "Slack Renamed")
        let third = Self.flow("c.example")
        store[third.id] = third
        #expect(store[third.id] == third)
    }
}
