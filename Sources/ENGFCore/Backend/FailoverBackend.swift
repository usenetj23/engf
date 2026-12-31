import Foundation

public actor FailoverBackend: FilterBackend {
    public nonisolated let id = "failover"
    public nonisolated let statusStream: AsyncStream<FilterStatus>
    public nonisolated let connectionEvents: AsyncStream<ConnectionEvent>
    public nonisolated let trafficSamples: AsyncStream<TrafficSampleEvent>
    public nonisolated let pendingAlerts: AsyncStream<PendingAlert>

    private let status: AsyncStream<FilterStatus>.Continuation
    private let events: AsyncStream<ConnectionEvent>.Continuation
    private let traffic: AsyncStream<TrafficSampleEvent>.Continuation
    private let alerts: AsyncStream<PendingAlert>.Continuation

    private let primary: any FilterBackend
    private let fallback: any FilterBackend
    private var usingPrimary = false
    private var held: [ConnectionEvent] = []
    var heldEventCount: Int { held.count }
    private var fallbackRunning = false
    private var tasks: [Task<Void, Never>] = []
    public nonisolated let primaryProblems: AsyncStream<String?>
    private let problems: AsyncStream<String?>.Continuation
    private var primaryProblem: String?

    public init(primary: any FilterBackend, fallback: any FilterBackend) {
        self.primary = primary
        self.fallback = fallback
        (statusStream, status) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(8))
        (connectionEvents, events) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (trafficSamples, traffic) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (pendingAlerts, alerts) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1_000))
        (primaryProblems, problems) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1))
    }

    public func start() async {
        guard tasks.isEmpty else { return }
        let (primary, fallback) = (primary, fallback)
        tasks = [
            Task { for await s in primary.statusStream { await self.primaryStatus(s) } },
            Task { for await e in primary.connectionEvents { self.forwardPrimary(e) } },
            Task { for await t in primary.trafficSamples { self.forward(t, fromPrimary: true) } },
            Task { for await a in primary.pendingAlerts { self.forward(a) } },
            Task { for await s in fallback.statusStream { self.fallbackStatus(s) } },
            Task { for await e in fallback.connectionEvents { self.forwardFallback(e) } },
            Task { for await t in fallback.trafficSamples { self.forward(t, fromPrimary: false) } },
            Task { for await a in fallback.pendingAlerts { self.forwardFallback(a) } },
        ]
        await startFallback()
        await primary.start()
    }

    public func stop() async {
        tasks.forEach { $0.cancel() }
        tasks.removeAll()
        await primary.stop()
        await fallback.stop()
        fallbackRunning = false
        held = []
    }

    public func apply(configuration: FilterConfiguration) async {
        await fallback.apply(configuration: configuration)
        guard ConfigurationValidator.problems(in: configuration).isEmpty else { return }
        await primary.apply(configuration: configuration)
    }

    public func setEnabled(_ enabled: Bool) async { await primary.setEnabled(enabled) }

    public func resolve(alert: PendingAlert, decision: AlertDecision) async { await primary.resolve(alert: alert, decision: decision) }

    private func primaryStatus(_ s: FilterStatus) async {
        switch s {
        case .active, .off:
            report(problem: nil)
            usingPrimary = true
            for event in held { events.yield(event) }
            held = []
            if fallbackRunning { fallbackRunning = false; await fallback.stop() }
            status.yield(s)
        case .monitoringOnly, .unavailable:
            if case .unavailable(let reason) = s { report(problem: reason) }
            usingPrimary = false
            await startFallback()
        }
    }

    private func report(problem: String?) {
        guard problem != primaryProblem else { return }
        primaryProblem = problem
        problems.yield(problem)
    }

    private func startFallback() async {
        guard !fallbackRunning, !usingPrimary else { return }
        fallbackRunning = true
        await fallback.start()
    }

    private func fallbackStatus(_ s: FilterStatus) { if !usingPrimary { status.yield(s) } }
    private func forwardFallback(_ e: ConnectionEvent) { if !usingPrimary { events.yield(e) } }

    private func forwardPrimary(_ e: ConnectionEvent) {
        guard !usingPrimary else { events.yield(e); return }
        if case .traffic = e { return }
        if held.count >= FilterLimits.ipcBuffer {
            let oldest = FilterLimits.ipcBuffer / 4
            held = held.prefix(oldest).filter(Self.isNotice) + held.dropFirst(oldest)
        }
        held.append(e)
    }

    private static func isNotice(_ e: ConnectionEvent) -> Bool {
        switch e {
        case .configurationFault, .configurationReverted: true
        default: false
        }
    }

    private func forward(_ t: TrafficSampleEvent, fromPrimary: Bool) { if fromPrimary == usingPrimary { traffic.yield(t) } }
    private func forward(_ a: PendingAlert) { alerts.yield(a) }
    private func forwardFallback(_ a: PendingAlert) { if !usingPrimary { alerts.yield(a) } }
}
