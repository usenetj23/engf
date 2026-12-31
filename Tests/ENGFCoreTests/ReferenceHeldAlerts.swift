import Foundation
@testable import ENGFCore

final class ReferenceHeldAlerts {
    private struct Held {
        var deadline: TimeInterval, requiresAllow: Bool, suspect: UUID?
    }

    private let capacity: Int
    private var held: [UUID: Held] = [:]
    private var appLeftAt: TimeInterval?

    init(capacity: Int) { self.capacity = capacity }

    var count: Int { held.count }

    func hold(_ id: UUID, now: TimeInterval, wait: TimeInterval, requiresAllow: Bool, suspect: UUID?) -> Bool {
        guard held[id] != nil || held.count < capacity else { return false }
        held[id] = Held(deadline: now + max(0, wait), requiresAllow: requiresAllow, suspect: suspect)
        return true
    }

    func answer(_ id: UUID, allow: Bool, origin: AlertDecision.Origin?) -> HeldAlerts.Answer {
        guard let item = held[id], let origin else { return .ignored }
        return allow && (origin == .user || !item.requiresAllow) ? .allow : .deny
    }

    func suspect(of id: UUID) -> UUID? { held[id]?.suspect }
    func release(_ id: UUID) { held[id] = nil }
    func appConnected(_ connected: Bool, now: TimeInterval) { appLeftAt = connected ? nil : appLeftAt ?? now }

    func due(now: TimeInterval, allowUnanswered: Bool) -> [(id: UUID, expiry: HeldAlerts.Expiry)] {
        let isAppGone = appLeftAt.map { now - $0 >= 10 } ?? false
        let due = held.compactMap { id, item -> (id: UUID, expiry: HeldAlerts.Expiry)? in
            if isAppGone { return (id, item.requiresAllow ? .noAppDeny : .noAppAllow) }
            guard now >= item.deadline else { return nil }
            return (id, allowUnanswered && !item.requiresAllow ? .unansweredAllow : .unansweredDeny)
        }.sorted { ReferenceFilter.number($0.id) < ReferenceFilter.number($1.id) }
        for (id, _) in due { held[id] = nil }
        return due
    }
}
