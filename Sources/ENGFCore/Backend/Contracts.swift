import Foundation

public typealias FlowDescriptor = ConnectionRequest

public typealias FilterConfiguration = RuleEngine.Configuration

public protocol RuleEvaluating: Sendable {
    func evaluate(_ flow: FlowDescriptor, configuration: FilterConfiguration, now: Date) -> Verdict
    func evaluate(_ flows: [FlowDescriptor], configuration: FilterConfiguration, now: Date) -> [Verdict]
}

extension RuleEvaluating {
    public func evaluate(_ flows: [FlowDescriptor], configuration: FilterConfiguration, now: Date) -> [Verdict] {
        flows.map { evaluate($0, configuration: configuration, now: now) }
    }
}

public struct RuleEngineEvaluator: RuleEvaluating {
    public init() {}
    public func evaluate(_ flow: FlowDescriptor, configuration: FilterConfiguration, now: Date) -> Verdict {
        RuleEngine(configuration).evaluate(flow, now: now)
    }
}

public struct TrafficSampleEvent: Sendable, Hashable {
    public var app: AppIdentity
    public var at: Date
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    public init(app: AppIdentity, at: Date, bytesIn: UInt64, bytesOut: UInt64) {
        self.app = app; self.at = at; self.bytesIn = bytesIn; self.bytesOut = bytesOut
    }
}

public protocol FilterBackend: Sendable {
    var id: String { get }
    var statusStream: AsyncStream<FilterStatus> { get }
    var connectionEvents: AsyncStream<ConnectionEvent> { get }
    var trafficSamples: AsyncStream<TrafficSampleEvent> { get }
    var pendingAlerts: AsyncStream<PendingAlert> { get }

    func start() async
    func stop() async
    func apply(configuration: FilterConfiguration) async
    func setEnabled(_ enabled: Bool) async
    func resolve(alert: PendingAlert, decision: AlertDecision) async
}

@MainActor
public protocol AlertQueueing: AnyObject {
    var alerts: [PendingAlert] { get }
    var currentIndex: Int { get }
    func enqueue(_ alert: PendingAlert)
    func show(_ id: UUID)
    func resolve(_ alert: PendingAlert) -> [PendingAlert]
    func withdraw(id: UUID)
    func showNext()
    func showPrevious()
}
