import Foundation

extension RuleCondition {
    public var coversEveryOutgoingConnection: Bool {
        app == .any && server == .any && port == .any && transport == .any && direction != .incoming
            && interface == .any && geo == .any && via == nil && script == nil && owner == nil
            && whileInterface == nil && !verifiedOnly
    }
}

extension RuleEngine {
    public func denyAllRule(at now: Date) -> Rule? {
        for rule in configuration.rules where rule.isEnabled && activeGroupIDs.contains(rule.groupID) && isInForce(rule, at: now) {
            let current = current(rule, at: now)
            guard current.action == .deny, current.condition.coversEveryOutgoingConnection, current.vpn == nil,
                  current.exitCountry == nil, current.exceptionForBlocklistID == nil else { continue }
            return current
        }
        return nil
    }
}
