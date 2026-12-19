import Testing
import Foundation
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Flush cadence")
struct FlushCadenceTests {
    private func connection(_ id: String) -> Connection {
        Connection(id: id, app: AppIdentity(name: "App", bundleID: "com.example.app", path: "/Applications/App.app/Contents/MacOS/App",
                                         signing: .developer("Example", team: "TEAM")),
                   endpoint: Endpoint(host: "example.com", ip: "203.0.113.7", port: 443, transport: .tcp), state: .established,
                   bytesSent: 10, bytesReceived: 20, isLive: true, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "Rule"))
    }

    private func stored(_ store: Store) async throws -> [String: UInt64] {
        Dictionary(uniqueKeysWithValues: try await store.loadSnapshot().connections.map { ($0.id, $0.bytesReceived) })
    }

    @Test func countersOfOpenFlowsWaitForTheMinuteButNewFlowsDoNot() async throws {
        let store = try Store(location: .memory)
        let model = AppModel(store: store)
        model.flows["new"] = connection("new")
        model.flowChanged("new")
        model.flows["moving"] = connection("moving")
        model.movedFlowIDs.insert("moving")

        model.flushDirtyState()
        await withCheckedContinuation { model.persist(.barrier($0)) }
        #expect(try await stored(store) == ["new": 20])

        model.flows["new"]?.bytesReceived = 500
        model.movedFlowIDs.insert("new")
        model.flushDirtyState(counters: true)
        await withCheckedContinuation { model.persist(.barrier($0)) }
        #expect(try await stored(store) == ["new": 500, "moving": 20])
        #expect(model.movedFlowIDs.isEmpty)
    }

    @Test func flushPersistenceSavesCounters() async throws {
        let store = try Store(location: .memory)
        let model = AppModel(store: store)
        model.flows["moving"] = connection("moving")
        model.movedFlowIDs.insert("moving")
        await model.flushPersistence()
        #expect(try await stored(store) == ["moving": 20])
    }

    @Test func aFlowSavedWholeLeavesTheCountersSet() throws {
        let model = AppModel(store: try Store(location: .memory))
        model.flows["a"] = connection("a")
        model.movedFlowIDs.insert("a")
        model.flowChanged("a")
        model.flushDirtyState()
        #expect(model.movedFlowIDs.isEmpty)
    }
}
