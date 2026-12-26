import Foundation
import ENGFCore

extension AppModel {
    func archivedSeparators(rules exported: Set<UUID>) -> [RulesArchive.Separator] {
        let known = exported.union(blocklists.map(\.id))
        return ruleSeparators.map { s in
            RulesArchive.Separator(id: s.id, name: s.name, color: s.color, members: s.members.filter(known.contains).sorted { $0.uuidString < $1.uuidString },
                                   groups: s.heldGroups.sorted { $0.uuidString < $1.uuidString },
                                   excluded: (s.excluded ?? []).filter(known.contains).sorted { $0.uuidString < $1.uuidString },
                                   isBelow: s.isAtBottom, isOff: !s.isActive, automatic: s.automatic?.rawValue,
                                   scheduleID: s.scheduleID, keepsAtBottom: s.keepsAtBottom)
        }
    }

    private func localOrder(_ archive: RulesArchive) -> [UUID]? {
        let here = Set(blocklists.map(\.id))
        return archive.order?.map { id in
            guard !here.contains(id), let name = archive.listNames?[id.uuidString],
                  let list = blocklists.first(where: { $0.name == name }) else { return id }
            return list.id
        }
    }

    private func separator(_ s: RulesArchive.Separator) -> RuleSeparator {
        var separator = RuleSeparator(id: s.id, name: s.name, color: s.color, members: Set(s.members))
        separator.groups = s.groups.isEmpty ? nil : Set(s.groups)
        separator.excluded = s.excluded.isEmpty ? nil : Set(s.excluded)
        separator.isBelow = s.isBelow ? true : nil
        separator.isOff = s.isOff ? true : nil
        separator.automatic = s.automatic.flatMap(RuleSeparator.Automatic.init)
        separator.scheduleID = s.scheduleID
        separator.keepsAtBottom = s.keepsAtBottom
        return separator
    }

    func restoreLayout(from archive: RulesArchive) -> String? {
        let wasTopToBottom = isTopToBottom
        orderHistory = []
        savedOrder = wasTopToBottom && localOrder(archive) == nil ? evaluationOrder : nil
        evaluationOrder = nil
        if let archived = archive.separators { restoreSeparators(archived.map(separator)) }
        guard let order = localOrder(archive) else {
            return wasTopToBottom ? "Rules are now evaluated by precedence, as in the file." : nil
        }
        evaluationOrder = EvaluationOrder.reconciled(order, rules: rules, blocklists: blocklists, atTop: isPlacedAtTop, hostGroups: hostGroups, section: section)
        reconcileOrder()
        return "Rules are now evaluated top to bottom, in the file’s order."
    }

    private func keepSectionSchedules(of archive: RulesArchive, added: Set<UUID>) {
        let theirs = (archive.separators ?? []).map(separator)
        for imported in archive.rules where added.contains(imported.id) {
            guard let wanted = theirs.holder(for: imported)?.scheduleID, var local = rule(id: imported.id),
                  ruleSeparators.holder(for: local)?.scheduleID != wanted, local.scheduleID != wanted else { continue }
            if local.scheduleID == nil { local.scheduleID = wanted } else { local.isEnabled = false }
            updateRule(local, by: .app)
        }
    }

    func mergeLayout(from archive: RulesArchive, added: Set<UUID>, addedGroups: Set<UUID>, groupIDs: [UUID: UUID]) -> String? {
        var next = ruleSeparators
        for archived in archive.separators ?? [] {
            var incoming = separator(archived)
            incoming.members.formIntersection(added)
            let groups = Set(incoming.heldGroups.map { groupIDs[$0] ?? $0 }).intersection(addedGroups)
            incoming.groups = groups.isEmpty ? nil : groups
            incoming.excluded = incoming.excluded.map { $0.intersection(added) }
            if let i = next.firstIndex(where: { $0.id == incoming.id || (incoming.automatic != nil && $0.automatic == incoming.automatic) }) {
                next[i].members.formUnion(incoming.members)
            } else if !incoming.members.isEmpty || !groups.isEmpty {
                next.append(incoming)
            }
        }
        restoreSeparators(next)
        keepSectionSchedules(of: archive, added: added)
        guard let wanted = localOrder(archive) else { return nil }
        guard let order = evaluationOrder else {
            return "The file’s top to bottom order was not applied, rules are evaluated by precedence."
        }
        let atTop = Set(rules.filter { added.contains($0.id) && isPlacedAtTop($0) }.map(\.id))
        evaluationOrder = [atTop, added.subtracting(atTop)].reduce(order) { EvaluationOrder.arranged($1, like: wanted, in: $0, section: section) }
        return nil
    }
}
