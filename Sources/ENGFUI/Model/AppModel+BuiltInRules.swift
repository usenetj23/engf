import Foundation
import ENGFCore

extension AppModel {
    nonisolated static var builtInTitle: String { tr("Built-in rule") }
    nonisolated static var builtInEditMessage: String { tr("Built-in rules cannot be edited. Switch the rule off, or add a rule of your own.") }
    nonisolated static var builtInDeleteMessage: String { tr("Built-in rules cannot be deleted. Switch them off instead.") }

    public func isBuiltIn(_ rule: Rule) -> Bool { BuiltInRules.isBuiltIn(ruleID: rule.id) }

    private func builtInRulesToRestore() -> [Rule] {
        let shipped = BuiltInRules.factory(createdAt: clock())
        let present = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return shipped.compactMap { rule in
            guard group(id: rule.groupID) != nil else { return nil }
            guard let current = present[rule.id] else { return rule }
            return BuiltInRules.isChanged(current) ? BuiltInRules.restored(current) : nil
        }
    }

    public var changedBuiltInRuleCount: Int { builtInRulesToRestore().count }

    @discardableResult
    public func restoreBuiltInRules() -> Int {
        let restore = builtInRulesToRestore()
        guard !restore.isEmpty else { return 0 }
        let loosens = restore.contains { wanted in rule(id: wanted.id).map { !RuleTightening.onlyTightens($0, to: wanted) } ?? false }
        guard !loosens || permitsChange(by: .user) else { return 0 }
        let byID = Dictionary(restore.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var next = rules.map { byID[$0.id] ?? $0 }
        let present = Set(next.map(\.id))
        next += restore.filter { !present.contains($0.id) }
        rules = next
        persist(.rules(restore))
        pushConfiguration()
        return restore.count
    }
}
