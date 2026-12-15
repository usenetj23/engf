import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Removing from history") struct RemoveHistoryTests {
    private func connection(_ host: String, direction: TrafficDirection = .outgoing) -> Connection {
        Connection(app: T.slack, endpoint: Endpoint(host: host, ip: "203.0.113.7", port: 443, transport: .tcp),
                   direction: direction, interface: NetworkInterface(name: "en0", kind: .wifi), firstSeen: Date(), lastSeen: Date(),
                   verdict: Verdict(action: .allow, source: .incomingDefault, reason: "test"))
    }

    @Test func removesTheConnectionAndItsLogEntriesOnly() async throws {
        let model = AppModel(store: try Store(location: .memory))
        await model.load()
        let gone = connection("gone.example"), kept = connection("kept.example")
        model.handle(.opened(gone))
        model.handle(.opened(kept))
        await model.flushPersistence()
        model.handle(.opened(gone))

        model.removeFromHistory([gone])
        await model.flushPersistence()

        #expect(model.connections.map(\.id) == [kept.id])
        let entries = try await model.store.logEntries(LogQuery(), since: .distantPast)
        #expect(entries.map(\.host) == ["kept.example"])
        #expect(try await model.store.connectionCount() == 1)
    }

    @Test func aLogEntryNamesItsConnection() {
        for direction in [TrafficDirection.outgoing, .incoming] {
            let c = connection("a.example", direction: direction)
            #expect(LogEntry(c).connectionID == c.id)
        }
    }
}

@MainActor
@Suite("Rule search scopes") struct RuleSearchScopeTests {
    private let row = RuleRow(rule: Rule(notes: "noisy", action: .deny,
                                         condition: RuleCondition(app: .app(AppRef(name: "Chat", bundleID: "com.example.chat",
                                                                                   path: "/Applications/Chat.app/Contents/MacOS/Chat",
                                                                                   identifyBy: .path)),
                                                                  server: .domain("ads.example")),
                                         groupID: UUID()),
                              groupName: "General", groupColor: .purple, groupIsEnabled: true, appName: "Chat",
                              serverText: "ads.example", portText: "Any", lifetimeText: "Forever", suggestion: nil)

    @Test(arguments: [(RuleSearchScope.application, "Chat"), (.server, "ads"), (.folder, "Applications"),
                      (.bundleID, "com.example"), (.notes, "noisy"), (.all, "com.example")])
    func findsInItsScope(scope: RuleSearchScope, query: String) {
        #expect(row.matches(search: query, in: scope))
    }

    @Test func leavesOtherFieldsOut() {
        #expect(!row.matches(search: "noisy", in: .server))
        #expect(!row.matches(search: "ads", in: .bundleID))
    }
}
