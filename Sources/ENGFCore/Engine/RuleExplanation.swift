import Foundation

public struct RuleCheck: Sendable, Hashable {
    public enum Kind: String, Sendable, Hashable, CaseIterable {
        case turnedOn, groupOn, inProfile, notExpired, schedule, sectionSchedule, appGroupSchedule
        case application, verifiedDeveloper, owner, script, startedBy, whileInterface
        case server, country, port, transport, direction, interface
        case vpn, exitCountry
        case sectionOn, thisMac
    }

    public var kind: Kind
    public var passed: Bool

    public init(_ kind: Kind, _ passed: Bool) {
        self.kind = kind; self.passed = passed
    }
}

public struct RuleExplanation: Sendable, Hashable, Identifiable {
    public var rule: Rule
    public var checks: [RuleCheck]
    public var decided: Bool
    public var givesWay = false

    public var id: UUID { rule.id }
    public var failed: [RuleCheck] { checks.filter { !$0.passed } }
    public var applies: Bool { checks.allSatisfy(\.passed) }
}

extension RuleEngine {
    public static let explainedRuleLimit = 5

    public func explain(_ request: ConnectionRequest, now: Date = Date()) -> [RuleExplanation] {
        core?.explain(request, decider: evaluate(request, now: now).matchedRuleID, now: now, limit: Self.explainedRuleLimit) ?? []
    }
}
