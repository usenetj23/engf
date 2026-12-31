import Foundation
import Observation
import ENGFCore

@Observable
public final class AlertQueue: AlertQueueing {
    public private(set) var alerts: [PendingAlert] = []
    public private(set) var currentIndex = 0

    @ObservationIgnored public var onOverflow: ((PendingAlert) -> Void)?
    @ObservationIgnored private let waiting: WaitingAlerts
    @ObservationIgnored private var held: [UUID: PendingAlert] = [:]

    public init(capacity: Int = FilterLimits.alertQueue) { waiting = WaitingAlerts(capacity: capacity) }

    public var current: PendingAlert? { alerts.indices.contains(currentIndex) ? alerts[currentIndex] : nil }

    private func refresh() {
        let state = waiting.state
        let next = state.waiting.compactMap { one in
            held[one.id].map { alert in
                var alert = alert
                alert.attemptCount = one.attempts
                return alert
            }
        }
        if next != alerts { alerts = next }
        if state.current != currentIndex { currentIndex = state.current }
    }

    public func enqueue(_ alert: PendingAlert) {
        switch waiting.add(alert) {
        case .known: return
        case .full: onOverflow?(alert)
        case .queued, .folded:
            held[alert.id] = alert
            refresh()
        }
    }

    @discardableResult
    public func resolve(_ alert: PendingAlert) -> [PendingAlert] {
        let shown = alerts.first { $0.id == alert.id }
        let answered = waiting.resolve(alert.id).compactMap { id in held.removeValue(forKey: id).map { id == shown?.id ? shown ?? $0 : $0 } }
        if !answered.isEmpty { refresh() }
        return answered
    }

    public func withdraw(id: UUID) {
        guard held.removeValue(forKey: id) != nil else { return }
        waiting.withdraw(id)
        refresh()
    }

    @discardableResult
    public func resolveAll(where matches: (PendingAlert) -> Bool) -> [PendingAlert] { alerts.filter(matches).flatMap { resolve($0) } }

    public func show(_ id: UUID) { waiting.show(id); refresh() }
    public func showNext() { waiting.showNext(); refresh() }
    public func showPrevious() { waiting.showPrevious(); refresh() }
}
