import Foundation
@testable import ENGFCore

enum ReferenceOpenFlowCut {
    static func applies(to request: ConnectionRequest, new: RuleEngine, old: RuleEngine, now: Date = Date()) -> Bool {
        let verdict = new.evaluate(request, now: now, isOpen: true)
        guard verdict.action == .deny else { return false }
        if new.isStrict { return true }
        let end = old.configuration.pause?.until ?? now
        let before = end > now ? now : end.addingTimeInterval(-1)
        let was = old.evaluate(request, now: before, isOpen: true)
        if was.source == .paused, isTimed(verdict, for: request.app, in: new.configuration) { return true }
        guard case .rule(let id) = verdict.source, let rule = new.configuration.rules.first(where: { $0.id == id }) else { return false }
        if rule.notes == LocalModelLimit.mark {
            return was.action != .deny || !old.applicableRules(for: request, now: before).contains { $0.id == id }
        }
        guard rule.lifetime != .forever || rule.scheduleID != nil else { return false }
        return !old.configuration.rules.contains { $0.id == id && $0.isEnabled && $0.action == .deny }
    }

    private static func isTimed(_ verdict: Verdict, for app: AppIdentity, in configuration: RuleEngine.Configuration) -> Bool {
        switch verdict.source {
        case .rule(let id):
            guard let rule = configuration.rules.first(where: { $0.id == id }) else { return false }
            if case .tag(let tag) = rule.condition.app {
                let groups = configuration.appGroups.filter { AppGroup.normalizedTags($0.tags).contains(tag) && $0.contains(app) }
                if !groups.isEmpty, groups.allSatisfy({ $0.scheduleID != nil }) { return true }
            }
            return rule.lifetime != .forever || RuleAnalyzer.isScheduled(rule, configuration.appGroups)
        case .blocklist(let id, _):
            return configuration.listSchedules[id] != nil || configuration.listGroupSchedules?[id] != nil
        default:
            return false
        }
    }

    static func applies(to request: ConnectionRequest, engine: RuleEngine, since: Date, now: Date) -> Bool {
        if isPaused(engine, at: since), !isPaused(engine, at: now), applies(to: request, new: engine, old: engine, now: now) { return true }
        return engine.openSchedules(at: since) != engine.openSchedules(at: now)
            && engine.evaluate(request, now: now).action == .deny && engine.evaluate(request, now: since, pastPause: true).action == .allow
    }

    static func isPaused(_ engine: RuleEngine, at time: Date) -> Bool {
        guard let pause = engine.configuration.pause, !engine.configuration.lockdown else { return false }
        return pause.until.map { time < $0 } ?? true
    }

    static func moved(_ engine: RuleEngine, since: Date, now: Date) -> RuleEngine.Moved {
        var moved: RuleEngine.Moved = engine.openSchedules(at: since) != engine.openSchedules(at: now) ? [.schedules] : []
        let hasEnded = engine.configuration.rules.contains { rule in
            guard rule.isEnabled, case .until(let end) = rule.lifetime else { return false }
            return end > since && end <= now
        }
        if hasEnded { moved.insert(.timedRule) }
        if isPaused(engine, at: since), !isPaused(engine, at: now) { moved.insert(.pause) }
        if hasEnded, engine.configuration.routingEnabled, engine.hasRelayRules { moved.insert(.route) }
        return moved
    }
}
