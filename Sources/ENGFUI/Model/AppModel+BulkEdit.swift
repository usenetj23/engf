import Foundation
import ENGFCore

public struct RuleBulkChange: Equatable, Sendable {
    public var action: RuleAction?
    public var isEnabled: Bool?
    public var isPriority: Bool?
    public var groupID: UUID?
    public var coversHelpers: Bool?
    public var vpn: VPNPolicy??
    public var anyVersion = false

    public init() {}
}

extension AppModel {
    @discardableResult
    public func apply(_ change: RuleBulkChange, to ids: [UUID]) -> [String] {
        guard change != RuleBulkChange() else { return [] }
        let wanted = Set(ids)
        var changed: [Rule] = []
        var problems: [String] = []
        for index in rules.indices where wanted.contains(rules[index].id) {
            var rule = rules[index]
            let problem = Self.apply(change, to: &rule)
            if let problem { problems.append(problem) }
            if let id = change.groupID, group(id: id) != nil, rule.groupID != id {
                rule.groupID = id
                rule.sortOrder = (rules.filter { $0.groupID == id }.map(\.sortOrder).max() ?? -1) + 1
            }
            guard rule != rules[index] else { continue }
            if let issue = validate(rule).first {
                if problem == nil { problems.append(issue) }
                continue
            }
            rule.modifiedAt = Date()
            rules[index] = rule
            changed.append(rule)
        }
        guard !changed.isEmpty else { return problems }
        persist(.rules(changed))
        pushConfiguration()
        return problems
    }

    private static func apply(_ change: RuleBulkChange, to rule: inout Rule) -> String? {
        var problem: String?
        if let action = change.action { rule.action = action }
        if let enabled = change.isEnabled { rule.isEnabled = enabled }
        if let priority = change.isPriority { rule.isPriority = priority }
        if rule.action != .ask && rule.scheduledAction != .ask { rule.blocksUnlessAllowed = nil }
        let allows = rule.action == .allow || rule.scheduledAction == .allow
        if let helpers = change.coversHelpers {
            switch rule.condition.app {
            case .app, .group, .tag: rule.coversHelpers = helpers ? true : nil
            case .any, .appleServices, .developer: if helpers { problem = "Helpers need an application." }
            }
        }
        if let vpn = change.vpn {
            if vpn == .exempt && !allows { problem = "Allowed without VPN fits Allow rules only." } else { rule.vpn = vpn }
        }
        if rule.vpn == .exempt && !allows { rule.vpn = nil }
        if change.anyVersion { problem = widen(&rule, allows: allows) ?? problem }
        return problem
    }

    private static func widen(_ rule: inout Rule, allows: Bool) -> String? {
        let none = "Any version needs a path with a version in it."
        guard case .app(var ref) = rule.condition.app else { return none }
        if ref.identifyBy == .signature { return nil }
        guard let path = ref.path else { return none }
        if VersionedPath.isPattern(path) { return nil }
        guard let pattern = VersionedPath.pattern(for: path) else { return none }
        guard ref.teamID != nil || !allows else { return "Allowing any version needs a developer signature." }
        ref.path = pattern
        ref.pinnedHash = nil
        rule.condition.app = .app(ref)
        return nil
    }
}
