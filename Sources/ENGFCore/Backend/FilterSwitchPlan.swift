import Foundation

public enum FilterSwitchPlan: Sendable, Equatable {
    case switchOn
    case switchOff
    case confirmHolder
    case waitForHolder

    public static func plan(wantsEnabled: Bool, holdsFilter: Bool, heldElsewhere: Bool) -> FilterSwitchPlan {
        if wantsEnabled { return .switchOn }
        if holdsFilter { return .switchOff }
        if heldElsewhere { return .waitForHolder }
        return .confirmHolder
    }
}
