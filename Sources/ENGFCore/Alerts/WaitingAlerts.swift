import ENGFRust
import Foundation

public final class WaitingAlerts {
    public enum Taken: UInt8, Sendable { case known, queued, folded, full }
    public struct State: Equatable, Sendable {
        public var waiting: [Waiting] = []
        public var current = 0
    }
    public struct Waiting: Equatable, Sendable {
        public let id: UUID
        public let attempts: Int
    }

    private let queue: OpaquePointer

    public init(capacity: Int) { queue = engf_alert_queue_new(max(1, capacity)) }
    deinit { engf_alert_queue_free(queue) }

    public func add(_ alert: PendingAlert) -> Taken {
        let key = Array(alert.dedupeKey.utf8)
        return Taken(rawValue: engf_alert_queue_add(queue, alert.id.halves, key, key.count, UInt64(max(0, alert.attemptCount)))) ?? .full
    }

    public func resolve(_ id: UUID) -> [UUID] {
        let count = engf_alert_queue_resolve(queue, id.halves)
        guard count > 0 else { return [] }
        return [EngfFlowId](unsafeUninitializedCapacity: count) { $1 = engf_alert_queue_answered(queue, $0.baseAddress, count) }.map { UUID($0) }
    }

    public func withdraw(_ id: UUID) { engf_alert_queue_change(queue, 0, id.halves) }
    public func show(_ id: UUID) { engf_alert_queue_change(queue, 1, id.halves) }
    public func showNext() { engf_alert_queue_change(queue, 2, UUID().halves) }
    public func showPrevious() { engf_alert_queue_change(queue, 3, UUID().halves) }

    public var state: State {
        var current = 0
        let count = engf_alert_queue_waiting(queue, nil, 0, &current)
        let waiting = [EngfWaitingAlert](unsafeUninitializedCapacity: count) { $1 = min(count, engf_alert_queue_waiting(queue, $0.baseAddress, count, nil)) }
        return State(waiting: waiting.map { Waiting(id: UUID($0.id), attempts: Int(clamping: $0.attempts)) }, current: current)
    }
}
