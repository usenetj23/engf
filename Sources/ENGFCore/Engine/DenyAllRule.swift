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
        var deciding: Rule?
        for rule in configuration.rules where rule.isEnabled && activeGroupIDs.contains(rule.groupID) && isInForce(rule, at: now) {
            let current = current(rule, at: now)
            guard current.action == .deny || current.action == .ask, current.condition.coversEveryOutgoingConnection,
                  current.vpn == nil, current.exitCountry == nil, current.exceptionForBlocklistID == nil else { continue }
            if let best = deciding, !decidesFirst(current, over: best) { continue }
            deciding = current
        }
        return deciding?.action == .deny ? deciding : nil
    }

    private func decidesFirst(_ rule: Rule, over other: Rule) -> Bool {
        if let positions {
            let place = positions[rule.id] ?? .max, otherPlace = positions[other.id] ?? .max
            if place != otherPlace { return place < otherPlace }
        } else if rule.isPriority != other.isPriority {
            return rule.isPriority
        }
        let specificity = rule.condition.specificity, otherSpecificity = other.condition.specificity
        if specificity != otherSpecificity { return specificity > otherSpecificity }
        return rule.action == .deny && other.action == .ask
    }
}
