import Foundation

extension Verdict {
    public var isReevaluable: Bool {
        switch source {
        case .oneTimeDecision, .filterDisabled, .paused: false
        default: true
        }
    }

    public func restated(by fresh: Verdict, mode: OperatingMode) -> Verdict? {
        guard fresh.source != .filterDisabled, fresh.source != .paused else { return nil }
        var next = fresh
        if fresh.action == .ask {
            guard isExplicit else { return nil }
            next = Verdict(action: action, source: .modeDefault(mode), reason: stored("No rule applies now, the earlier decision stands"))
        }
        return next == self ? nil : next
    }
}
