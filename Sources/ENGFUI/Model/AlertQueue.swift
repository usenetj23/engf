import Foundation
import Observation
import ENGFCore

@Observable
public final class AlertQueue: AlertQueueing {
    public private(set) var alerts: [PendingAlert] = []
    public private(set) var currentIndex = 0

    @ObservationIgnored public let capacity: Int
    @ObservationIgnored public var onOverflow: ((PendingAlert) -> Void)?
    @ObservationIgnored private var folded: [UUID: [PendingAlert]] = [:]
    @ObservationIgnored private var queuedByKey: [String: UUID] = [:]
    @ObservationIgnored private var held: Set<UUID> = []

    public init(capacity: Int = FilterLimits.alertQueue) { self.capacity = max(1, capacity) }

    public var current: PendingAlert? { alerts.indices.contains(currentIndex) ? alerts[currentIndex] : nil }

    private func position(of id: UUID) -> Int? { alerts.firstIndex { $0.id == id } }

    public func enqueue(_ alert: PendingAlert) {
        guard !held.contains(alert.id) else { return }
        let key = alert.dedupeKey
        if let primary = queuedByKey[key], let at = position(of: primary) {
            alerts[at].attemptCount += max(1, alert.attemptCount)
            folded[primary, default: []].append(alert)
            held.insert(alert.id)
            return
        }
        guard alerts.count < capacity else { onOverflow?(alert); return }
        alerts.append(alert)
        queuedByKey[key] = alert.id
        held.insert(alert.id)
    }

    @discardableResult
    public func resolve(_ alert: PendingAlert) -> [PendingAlert] {
        if let at = position(of: alert.id) { return answerQueued(at: at) }
        return unfold(alert.id) ? [alert] : []
    }

    private func answerQueued(at index: Int) -> [PendingAlert] {
        let primary = alerts.remove(at: index)
        queuedByKey[primary.dedupeKey] = nil
        let answered = [primary] + (folded.removeValue(forKey: primary.id) ?? [])
        held.subtract(answered.map(\.id))
        if index < currentIndex { currentIndex -= 1 }
        currentIndex = max(0, min(currentIndex, alerts.count - 1))
        return answered
    }

    private func unfold(_ id: UUID) -> Bool {
        guard let primary = folded.first(where: { $0.value.contains { $0.id == id } })?.key else { return false }
        folded[primary]?.removeAll { $0.id == id }
        held.remove(id)
        if let at = position(of: primary) { alerts[at].attemptCount = max(1, alerts[at].attemptCount - 1) }
        return true
    }

    public func withdraw(id: UUID) {
        guard let at = position(of: id) else { _ = unfold(id); return }
        guard var waiting = folded.removeValue(forKey: id), !waiting.isEmpty else { _ = answerQueued(at: at); return }
        var successor = waiting.removeFirst()
        successor.attemptCount = max(1, alerts[at].attemptCount - 1)
        if !waiting.isEmpty { folded[successor.id] = waiting }
        queuedByKey[successor.dedupeKey] = successor.id
        held.remove(id)
        alerts[at] = successor
    }

    @discardableResult
    public func resolveAll(where matches: (PendingAlert) -> Bool) -> [PendingAlert] {
        var answered: [PendingAlert] = []
        for alert in alerts where matches(alert) { answered += resolve(alert) }
        return answered
    }

    public func show(_ id: UUID) {
        guard let at = position(of: id) else { return }
        currentIndex = at
    }

    public func showNext() {
        guard currentIndex + 1 < alerts.count else { return }
        currentIndex += 1
    }

    public func showPrevious() {
        guard currentIndex > 0 else { return }
        currentIndex -= 1
    }
}
