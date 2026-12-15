import Foundation
import Testing
@testable import ENGFCore

@Suite("Route outcome") struct RouteOutcomeTests {
    private let ruleID = UUID()

    @Test func textNamesTheRealOutcome() {
        #expect(RouteOutcome(kind: .via, target: "en0").text == "via en0")
        #expect(RouteOutcome(kind: .direct, target: "en14").text == "direct, en14 unavailable")
        #expect(RouteOutcome(kind: .blocked, target: "en14").text == "blocked, en14 unavailable")
        #expect(RouteOutcome.suffix(nil) == "")
        #expect(RouteOutcome.suffix(RouteOutcome(kind: .via, target: "en0")) == ", via en0")
    }

    @Test func eventRoundTripsThroughIPC() throws {
        let outcome = RouteOutcome(kind: .via, target: "en0", ruleID: ruleID)
        let data = try #require(FilterIPC.encode([FilterIPC.Event.routed(id: "a|b|443|tcp|outgoing", outcome: outcome)]))
        let back = try #require(FilterIPC.decode([FilterIPC.Event].self, from: data))
        guard case .routed(let id, let decoded)? = back.first else { Issue.record("not a routed event"); return }
        #expect(id == "a|b|443|tcp|outgoing")
        #expect(decoded == outcome)
    }

    @Test func connectionFromAnOlderFilterDecodesWithoutRoute() throws {
        let c = Connection(app: Fx.slack, endpoint: Endpoint(host: "a.example", ip: "203.0.113.1", port: 443, transport: .tcp),
                           verdict: Verdict(action: .allow, source: .oneTimeDecision, reason: "r"))
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(c)) as? [String: Any])
        object["route"] = nil
        let old = try JSONSerialization.data(withJSONObject: object)
        #expect(try JSONDecoder().decode(Connection.self, from: old).route == nil)
        var routed = c
        routed.route = RouteOutcome(kind: .blocked, target: "en0", ruleID: ruleID)
        let again = try JSONDecoder().decode(Connection.self, from: JSONEncoder().encode(routed))
        #expect(again.route == routed.route)
    }

    @Test func unknownKindFromANewerFilterStillDecodes() throws {
        let json = Data(#"{"kind":"tunnelled","target":"utun9"}"#.utf8)
        let decoded = try JSONDecoder().decode(RouteOutcome.self, from: json)
        #expect(decoded.kind == .unknown)
    }

    @Test func logRoundTripsThroughStoreAndLaterUpdate() async throws {
        let store = try Store(location: .memory)
        let now = Date()
        let routed = LogEntry(at: now, appID: "app", appName: "App", action: .allow, host: "a.example", ip: "203.0.113.1", port: 443,
                              transport: .tcp, direction: .outgoing, interface: "en14", country: "", reason: "Allowed",
                              route: RouteOutcome(kind: .via, target: "en0", ruleID: ruleID))
        let plain = LogEntry(at: now, appID: "app", appName: "App", action: .allow, host: "b.example", ip: "203.0.113.2", port: 443,
                             transport: .tcp, direction: .outgoing, interface: "en0", country: "", reason: "Allowed")
        try await store.append(log: [routed, plain])
        let rows = try await store.logEntries(LogQuery(), since: now.addingTimeInterval(-60), limit: 10)
        #expect(rows.first { $0.host == "a.example" }?.route == routed.route)
        #expect(rows.first { $0.host == "b.example" }?.route == nil)

        let late = RouteOutcome(kind: .direct, target: "en0", ruleID: ruleID)
        try await store.setRoute(late, appID: "app", host: "b.example", transport: .tcp, direction: .outgoing, port: 443)
        let after = try await store.logEntries(LogQuery(), since: now.addingTimeInterval(-60), limit: 10)
        #expect(after.first { $0.host == "b.example" }?.route == late)
        #expect(after.first { $0.host == "a.example" }?.route == routed.route)
        #expect(LogEntry.csv(after).contains("direct, en0 unavailable"))
    }

    @Test func connectionsOpenedAtOnceEachGetTheirOwnRoute() async throws {
        let store = try Store(location: .memory)
        let now = Date()
        let older = LogEntry(at: now.addingTimeInterval(-30), appID: "app", appName: "App", action: .allow, host: "a.example",
                             ip: "203.0.113.1", port: 443, transport: .tcp, direction: .outgoing, interface: "en14", country: "", reason: "Allowed")
        let entry = LogEntry(at: now, appID: "app", appName: "App", action: .allow, host: "a.example", ip: "203.0.113.1", port: 443,
                             transport: .tcp, direction: .outgoing, interface: "en14", country: "", reason: "Allowed")
        try await store.append(log: [older, entry, entry, entry])
        let via = RouteOutcome(kind: .via, target: "en0", ruleID: ruleID)
        for _ in 0..<4 {
            try await store.setRoute(via, appID: "app", host: "a.example", transport: .tcp, direction: .outgoing, port: 443,
                                     since: now.addingTimeInterval(-1))
        }
        let rows = try await store.logEntries(LogQuery(), since: now.addingTimeInterval(-60), limit: 10)
        #expect(rows.filter { $0.at >= now.addingTimeInterval(-1) }.allSatisfy { $0.route == via })
        #expect(rows.first { $0.at < now.addingTimeInterval(-1) }?.route == nil)
    }

    @Test func aStoredEntryTheKillSwitchClosedBecomesDenied() async throws {
        let store = try Store(location: .memory)
        let now = Date()
        let entry = LogEntry(at: now, appID: "app", appName: "App", action: .allow, host: "a.example", ip: "203.0.113.1", port: 443,
                             transport: .tcp, direction: .outgoing, interface: "en14", country: "", reason: "Allowed")
        try await store.append(log: [entry])
        try await store.setRoute(RouteOutcome(kind: .blocked, target: "en0", ruleID: ruleID), appID: "app", host: "a.example",
                                 transport: .tcp, direction: .outgoing, port: 443, since: now.addingTimeInterval(-1))
        let rows = try await store.logEntries(LogQuery(), since: now.addingTimeInterval(-60), limit: 10)
        #expect(rows.first?.action == .deny && rows.first?.route?.kind == .blocked)
    }

    @Test func aLateReportLeavesAnOlderConnectionsEntryAlone() async throws {
        let store = try Store(location: .memory)
        let now = Date()
        let old = LogEntry(at: now.addingTimeInterval(-600), appID: "app", appName: "App", action: .allow, host: "a.example",
                           ip: "203.0.113.1", port: 443, transport: .tcp, direction: .outgoing, interface: "en14", country: "", reason: "Allowed")
        try await store.append(log: [old])
        try await store.setRoute(RouteOutcome(kind: .blocked, target: "en0", ruleID: ruleID), appID: "app", host: "a.example",
                                 transport: .tcp, direction: .outgoing, port: 443, now: now)
        let rows = try await store.logEntries(LogQuery(), since: now.addingTimeInterval(-3_600), limit: 10)
        #expect(rows.first?.action == .allow && rows.first?.route == nil)
    }
}
