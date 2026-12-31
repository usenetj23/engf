import Foundation
@testable import ENGFCore

struct ReferenceRuleGroupPlan {
    var added: [Rule] = []
    var removed: Set<UUID> = []
    var moved: Set<UUID> = []
    var listsPlainRules = false
    var leftOut = 0
    var items: [RuleGroupSubscription.Item] = []
    var entries: BlocklistEntries

    init(_ content: RuleGroupContent, for subscription: RuleGroupSubscription, rules: [Rule], listBlocks: Bool, placed: Set<UUID>, inOrder: Bool, now: Date) {
        let made = Set(subscription.items.map(\.id))
        let live = Dictionary(rules.lazy.filter { made.contains($0.id) }.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let known = Dictionary(subscription.items.map { ($0.condition, $0) }, uniquingKeysWith: { first, _ in first })
        let isApplied = { (item: RuleGroupSubscription.Item) in live[item.id].map { subscription.owns($0, as: item) && $0.isEnabled } ?? false }

        var wanted = content.conditions
        entries = content.entries
        let plain = Dictionary(wanted.compactMap { c in RuleGroupContent.plainEntry(c).map { (c, $0) } }, uniquingKeysWith: { first, _ in first })
        if subscription.listsPlainRules == true || !inOrder && plain.count > RuleGroupContent.maxPlainRules {
            listsPlainRules = true
            let moves = Set(plain.keys.filter { known[$0].map { listBlocks && !inOrder && !placed.contains($0.id) && isApplied($0) } ?? true })
            let listed = Set(entries.map(\.value))
            entries = BlocklistEntries(Array(entries) + wanted.filter(moves.contains).compactMap { plain[$0] }.filter { !listed.contains($0.value) })
            wanted.removeAll(where: moves.contains)
            moved = Set(moves.compactMap { known[$0]?.id })
        } else if inOrder {
            var room = max(0, RuleGroupContent.maxRules - wanted.count { plain[$0] == nil || known[$0] != nil })
            wanted = wanted.filter { condition in
                guard plain[condition] != nil, known[condition] == nil else { return true }
                guard room > 0 else { leftOut += 1; return false }
                room -= 1
                return true
            }
        }

        for condition in wanted {
            guard var item = known[condition] else {
                let rule = Rule(action: .deny, condition: condition, createdAt: now, groupID: subscription.groupID)
                added.append(rule)
                items.append(.init(id: rule.id, condition: condition))
                continue
            }
            if item.isAbsent == true, live[item.id] == nil {
                added.append(Rule(id: item.id, action: .deny, condition: condition, isEnabled: false, createdAt: now, groupID: subscription.groupID))
            }
            item.isAbsent = nil
            items.append(item)
        }
        let kept = Set(wanted)
        for var item in subscription.items where !kept.contains(item.condition) {
            if let rule = live[item.id], subscription.owns(rule, as: item) {
                removed.insert(rule.id)
                guard !rule.isEnabled else { continue }
                item.isAbsent = true
            }
            items.append(item)
        }
    }
}
