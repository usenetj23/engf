import Foundation

public enum OpenFlowCut {
    public static func applies(to request: ConnectionRequest, new: RuleEngine, old: RuleEngine, now: Date = Date()) -> Bool {
        let verdict = new.evaluate(request, now: now)
        guard verdict.action == .deny, case .rule(let id) = verdict.source,
              let rule = new.configuration.rules.first(where: { $0.id == id }),
              rule.lifetime != .forever || rule.scheduleID != nil else { return false }
        return !old.configuration.rules.contains { $0.id == id && $0.isEnabled && $0.action == .deny }
    }

    public static func applies(to request: ConnectionRequest, engine: RuleEngine, since: Date, now: Date) -> Bool {
        engine.openSchedules(at: since) != engine.openSchedules(at: now)
            && engine.evaluate(request, now: now).action == .deny && engine.evaluate(request, now: since).action == .allow
    }
}
