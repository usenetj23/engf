import ENGFRust
import Foundation

public enum HeldAlerts {
    public enum Holding: UInt8, Sendable {
        case held = 0
        case full
        case stale
    }

    public enum Answer: UInt8, Sendable {
        case ignored = 0
        case allow
        case deny
    }

    public enum Expiry: UInt8, Sendable, Equatable {
        case unansweredAllow = 1
        case unansweredDeny = 2
        case noAppAllow = 3
        case noAppDeny = 4

        public var allows: Bool { self == .unansweredAllow || self == .noAppAllow }
    }

    static func code(_ origin: AlertDecision.Origin) -> UInt8 {
        switch origin {
        case .user: 0
        case .alertsOff: 1
        case .queueFull: 2
        case .firstStart: 3
        case .watched: 4
        }
    }
}

extension OpenFlows {
    public func hold(_ alert: UUID, of id: UUID, _ item: Waiting, now: TimeInterval, wait: TimeInterval, requiresAllow: Bool, suspect: UUID? = nil) -> HeldAlerts.Holding {
        let none = EngfFlowId(high: 0, low: 0)
        let question = EngfHeldQuestion(alert: alert.halves, suspect: suspect?.halves ?? none, wait: wait, requires_allow: requiresAllow, has_suspect: suspect != nil)
        let holding = HeldAlerts.Holding(rawValue: engf_held_alerts_hold(flows, id.halves, question, now)) ?? .stale
        if holding == .held { waiting[alert] = item }
        return holding
    }

    public func waiting(_ alert: UUID) -> Waiting? { waiting[alert] }
    public var allWaiting: [(alert: UUID, item: Waiting)] { waiting.map { ($0.key, $0.value) } }

    public func lookThroughWaiting() -> [(alert: UUID, item: Waiting)] {
        rulesChanged()
        return allWaiting.filter { held(1, $0.alert) == 1 }
    }

    public func end(_ alert: UUID, keep: (inout Waiting) -> Void) -> Waiting? {
        guard var item = waiting[alert] else { return nil }
        switch held(4, alert) {
        case 1: return item
        case 2:
            keep(&item)
            waiting[alert] = item
        default: break
        }
        return nil
    }

    public func returned(_ alert: UUID) -> Waiting? { held(2, alert) == 1 ? waiting[alert] : nil }

    public func unreturned(now: TimeInterval) -> [UUID] {
        let count = waiting.count
        guard count > 0 else { return [] }
        return [EngfFlowId](unsafeUninitializedCapacity: count) { $1 = engf_held_alerts_unreturned(flows, now, $0.baseAddress, count) }.map { UUID($0) }
    }

    @discardableResult
    public func release(_ alert: UUID) -> Bool {
        waiting[alert] = nil
        return held(3, alert) == 1
    }

    public func answer(_ alert: UUID, allow: Bool, origin: AlertDecision.Origin?, keep: (inout Waiting) -> Void = { _ in }) -> HeldAlerts.Answer {
        let answer = HeldAlerts.Answer(rawValue: engf_held_alerts_answer(flows, alert.halves, allow, origin.map(HeldAlerts.code) ?? .max)) ?? .ignored
        if answer == .deny, origin == .user, var item = waiting[alert] {
            keep(&item)
            waiting[alert] = item
        }
        return answer
    }

    public func claim(_ alert: UUID) -> Bool { held(5, alert) == 1 }

    public func suspect(of alert: UUID) -> UUID? {
        var suspect = EngfFlowId(high: 0, low: 0)
        return engf_held_alerts_suspect(flows, alert.halves, &suspect) ? UUID(suspect) : nil
    }

    public func appConnected(_ connected: Bool, now: TimeInterval) { engf_held_alerts_app(flows, connected, now) }

    public func due(now: TimeInterval, allowUnanswered: Bool) -> [(alert: UUID, expiry: HeldAlerts.Expiry)] {
        let count = waiting.count
        guard count > 0 else { return [] }
        var kinds = [UInt8](repeating: 0, count: count)
        let alerts = [EngfFlowId](unsafeUninitializedCapacity: count) { $1 = engf_held_alerts_due(flows, now, allowUnanswered, $0.baseAddress, &kinds, count) }
        return zip(alerts, kinds).compactMap { alert, kind in HeldAlerts.Expiry(rawValue: kind).map { (UUID(alert), $0) } }
    }

    private func held(_ step: UInt8, _ alert: UUID) -> UInt8 { engf_held_alerts_step(flows, step, alert.halves) }
}
