import Foundation
import Synchronization
import Testing
@testable import ENGFCore

private final class ScriptedBackend: FilterBackend, @unchecked Sendable {
    let id: String
    let statusStream: AsyncStream<FilterStatus>
    let connectionEvents: AsyncStream<ConnectionEvent>
    let events: AsyncStream<ConnectionEvent>.Continuation
    let trafficSamples = AsyncStream.makeStream(of: TrafficSampleEvent.self).stream
    let pendingAlerts = AsyncStream.makeStream(of: PendingAlert.self).stream
    private let status: AsyncStream<FilterStatus>.Continuation
    private let onStart: FilterStatus?

    init(id: String, onStart: FilterStatus? = nil) {
        self.id = id
        self.onStart = onStart
        (statusStream, status) = AsyncStream.makeStream(of: FilterStatus.self)
        (connectionEvents, events) = AsyncStream.makeStream(of: ConnectionEvent.self)
    }

    func report(_ s: FilterStatus) { status.yield(s) }
    func start() async { if let onStart { status.yield(onStart) } }
    func stop() async {}
    private let taken = Mutex(0)
    var configurationsTaken: Int { taken.withLock { $0 } }
    func apply(configuration: FilterConfiguration) async { taken.withLock { $0 += 1 } }
    func setEnabled(_ enabled: Bool) async {}
    func resolve(alert: PendingAlert, decision: AlertDecision) async {}
}

@Suite("Failover backend") struct FailoverBackendTests {
    @Test func whatTheFilterWouldRefuseIsNotSentToIt() async {
        let primary = ScriptedBackend(id: "extension"), fallback = ScriptedBackend(id: "observer")
        let backend = FailoverBackend(primary: primary, fallback: fallback)
        for rule in [Fx.rule(.deny, server: .regex("(")), Fx.rule(.deny)] { await backend.apply(configuration: ConfigurationGateTests.configuration([rule])) }
        #expect(primary.configurationsTaken == 1 && fallback.configurationsTaken == 2)
    }

    @Test func theFilterExtensionsReasonReachesTheAppWhileOnlyMonitoring() async {
        let primary = ScriptedBackend(id: "extension")
        let fallback = ScriptedBackend(id: "observer", onStart: .monitoringOnly)
        let backend = FailoverBackend(primary: primary, fallback: fallback)
        var statuses = backend.statusStream.makeAsyncIterator()
        var problems = backend.primaryProblems.makeAsyncIterator()
        await backend.start()
        #expect(await statuses.next() == .monitoringOnly)

        primary.report(.unavailable(reason: "Lost contact with the filter extension; reconnecting"))
        #expect(await problems.next() == .some("Lost contact with the filter extension; reconnecting"))

        primary.report(.active)
        #expect(await problems.next() == .some(nil))
        #expect(await statuses.next() == .active)
        await backend.stop()
    }

    @Test func whatTheFilterKeptWhileTheAppWasClosedIsPassedOn() async throws {
        let primary = ScriptedBackend(id: "extension")
        let fallback = ScriptedBackend(id: "observer", onStart: .monitoringOnly)
        let backend = FailoverBackend(primary: primary, fallback: fallback)
        await backend.start()
        let at = Date(timeIntervalSince1970: 1_000)
        primary.events.yield(.closed(id: "first", at: at))
        primary.events.yield(.traffic(id: "first", bytesSent: 5, bytesReceived: 5, at: at))
        primary.events.yield(.closed(id: "second", at: at))
        while await backend.heldEventCount < 2 { await Task.yield() }
        primary.report(.active)
        var statuses = backend.statusStream.makeAsyncIterator()
        while let status = await statuses.next(), status != .active {}
        fallback.events.yield(.closed(id: "observed", at: at))
        try await Task.sleep(for: .milliseconds(50))
        primary.events.yield(.closed(id: "third", at: at))

        var ids: [String] = []
        for await event in backend.connectionEvents {
            guard case .closed(let id, _) = event else { Issue.record("traffic is not passed on late"); continue }
            ids.append(id)
            if ids.count == 3 { break }
        }
        #expect(ids == ["first", "second", "third"])
        #expect(await backend.heldEventCount == 0)
        await backend.stop()
    }

    @Test func whatIsKeptIsLimitedAndNoticesStay() async throws {
        let primary = ScriptedBackend(id: "extension")
        let backend = FailoverBackend(primary: primary, fallback: ScriptedBackend(id: "observer", onStart: .monitoringOnly))
        await backend.start()
        let at = Date(timeIntervalSince1970: 1_000), limit = FilterLimits.ipcBuffer
        primary.events.yield(.configurationFault(ConfigurationFault(kind: .rejected, reason: "test", at: at)))
        for i in 1 ..< limit { primary.events.yield(.closed(id: "\(i)", at: at)) }
        while await backend.heldEventCount < limit { await Task.yield() }
        primary.events.yield(.closed(id: "\(limit)", at: at))
        while await backend.heldEventCount == limit { await Task.yield() }
        primary.report(.active)
        var statuses = backend.statusStream.makeAsyncIterator()
        while let status = await statuses.next(), status != .active {}
        primary.events.yield(.closed(id: "end", at: at))

        var ids: [String] = [], faults = 0
        for await event in backend.connectionEvents {
            if case .configurationFault = event { faults += 1; continue }
            guard case .closed(let id, _) = event else { continue }
            if id == "end" { break }
            ids.append(id)
        }
        #expect(faults == 1)
        #expect(ids.first == "\(limit / 4)" && ids.last == "\(limit)")
        await backend.stop()
    }
}
