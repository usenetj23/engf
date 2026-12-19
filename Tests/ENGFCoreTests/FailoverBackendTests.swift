import Foundation
import Testing
@testable import ENGFCore

private final class ScriptedBackend: FilterBackend, @unchecked Sendable {
    let id: String
    let statusStream: AsyncStream<FilterStatus>
    let connectionEvents = AsyncStream.makeStream(of: ConnectionEvent.self).stream
    let trafficSamples = AsyncStream.makeStream(of: TrafficSampleEvent.self).stream
    let pendingAlerts = AsyncStream.makeStream(of: PendingAlert.self).stream
    private let status: AsyncStream<FilterStatus>.Continuation
    private let onStart: FilterStatus?

    init(id: String, onStart: FilterStatus? = nil) {
        self.id = id
        self.onStart = onStart
        (statusStream, status) = AsyncStream.makeStream(of: FilterStatus.self)
    }

    func report(_ s: FilterStatus) { status.yield(s) }
    func start() async { if let onStart { status.yield(onStart) } }
    func stop() async {}
    func apply(configuration: FilterConfiguration) async {}
    func setEnabled(_ enabled: Bool) async {}
    func resolve(alert: PendingAlert, decision: AlertDecision) async {}
}

@Suite("Failover backend") struct FailoverBackendTests {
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
}
