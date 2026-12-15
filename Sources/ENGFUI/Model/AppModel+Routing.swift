
import Foundation
import ENGFCore

public enum RoutingState: Equatable, Sendable {
    case inactive, starting, active
    case failed(String)
}

extension AppModel {
    var wantsRoutingProxy: Bool {
        settings.routingEnabled && filterEnabled
            && (enforcedRules.contains { $0.isEnabled && $0.asksForRelay } || settings.appLimits.contains { $0.speed.isActive })
    }

    public var hasRoutingKillSwitch: Bool {
        settings.routingEnabled && enforcedRules.contains { $0.isEnabled && $0.asksForRelay && $0.routeVia != nil && $0.routeIfUnavailable == .block }
    }

    public var routingKillSwitchUnguarded: Bool { hasRoutingKillSwitch && routingState != .active }

    public func setRoutingState(_ state: RoutingState) {
        guard routingState != state else { return }
        routingState = state
    }

    public func refreshRouting() {
        guard !storeUnreadable else { return }
        onRoutingChanged?(wantsRoutingProxy)
    }

    public var routingStatusText: String {
        guard settings.routingEnabled else { return "Off" }
        switch routingState {
        case .active: return "On"
        case .starting: return "Starting"
        case .failed(let reason): return "Not running (\(reason))"
        case .inactive: return wantsRoutingProxy ? "Not running" : "Not needed, no rule routes or sets a priority and no speed limit is set"
        }
    }
}
