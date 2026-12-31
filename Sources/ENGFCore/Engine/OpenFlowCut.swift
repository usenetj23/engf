import Foundation

public enum OpenFlowCut {
    public static func applies(to request: ConnectionRequest, new: RuleEngine, old: RuleEngine, now: Date = Date()) -> Bool {
        guard let core = new.core, let before = old.core else { return new.evaluate(request, now: now, isOpen: true).action == .deny }
        return core.cuts(request, after: before, now: now)
    }

    public static func applies(to request: ConnectionRequest, engine: RuleEngine, since: Date, in zone: TimeZone = .current, now: Date, moved: RuleEngine.Moved) -> Bool {
        if moved.contains(.pause), applies(to: request, new: engine, old: engine, now: now) { return true }
        return moved.contains(.schedules) && engine.core?.schedulesCut(request, since: since, in: zone, now: now) == true
    }
}
