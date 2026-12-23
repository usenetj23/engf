import Foundation
import ENGFCore

extension AppModel {
    var pasteTargetGroup: RuleGroup? {
        if case .group(let id) = effectiveRulesScope, let shown = group(id: id) { return shown }
        return defaultGroup
    }

    private func pasteDestination(of rule: Rule) -> UUID? { group(id: rule.groupID)?.id ?? pasteTargetGroup?.id }

    private func essence(_ rule: Rule, in groupID: UUID) -> Rule {
        var bare = rule
        bare.id = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        bare.groupID = groupID
        bare.createdAt = .distantPast; bare.modifiedAt = nil; bare.lastMatchedAt = nil; bare.matchCount = 0
        bare.sortOrder = 0; bare.isUnapproved = false; bare.isAutomaticBlock = nil; bare.sectionScheduleID = nil; bare.name = ""; bare.notes = ""
        return bare
    }

    func newAmongPasted(_ pasted: [Rule]) -> [Rule] {
        var known = Set(rules.map { essence($0, in: $0.groupID) })
        return pasted.filter { rule in
            guard let groupID = pasteDestination(of: rule) else { return false }
            return known.insert(essence(rule, in: groupID)).inserted
        }
    }

    func pasteRules(_ pasted: [Rule], anchor: UUID?, schedules new: [Schedule]) -> [Rule] {
        let before = schedules
        schedules += new.filter { schedule in pasted.contains { $0.scheduleID == schedule.id } }
        let added = pasteRules(pasted, anchor: anchor)
        if added.isEmpty { schedules = before } else if schedules != before { persistSchedules() }
        return added
    }

    @discardableResult
    func pasteRules(_ pasted: [Rule], anchor: UUID?) -> [Rule] {
        guard pasteTargetGroup != nil else {
            fail("No rule group", "Create a rule group first.")
            return []
        }
        if let issue = pasted.lazy.compactMap({ self.validate($0).first }).first {
            fail("Can’t add the rules", issue)
            return []
        }
        var next: [UUID: Int] = [:]
        let added = newAmongPasted(pasted).compactMap { pasted -> Rule? in
            guard let groupID = pasteDestination(of: pasted) else { return nil }
            var rule = pasted
            rule.id = UUID(); rule.groupID = groupID
            rule.sortOrder = next[groupID] ?? (rules.filter { $0.groupID == groupID }.map(\.sortOrder).max() ?? -1) + 1
            next[groupID] = rule.sortOrder + 1
            rule.createdAt = clock(); rule.modifiedAt = nil; rule.lastMatchedAt = nil; rule.matchCount = 0
            rule.isUnapproved = false; rule.isAutomaticBlock = nil; rule.sectionScheduleID = nil
            return rule
        }
        guard !added.isEmpty else { return [] }
        rules.append(contentsOf: added)
        persist(.rules(added))
        let ids = added.map(\.id)
        if let anchor {
            if ruleSeparators.contains(where: { $0.id == anchor }) {
                assign(ids, toSeparator: anchor, by: .app)
            } else if rule(id: anchor) != nil {
                moveInOrder(ids, before: anchor, separator: section(anchor), by: .app)
            }
        }
        if let order = evaluationOrder {
            evaluationOrder = EvaluationOrder.arranged(Set(ids), like: ids, in: order, section: section)
        }
        pushConfiguration()
        return added
    }
}
