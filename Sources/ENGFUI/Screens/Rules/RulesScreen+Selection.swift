import ENGFCore
import SwiftUI

extension RulesScreen {
    func orderedRules(_ ids: Set<UUID>) -> [Rule] {
        ids.isEmpty ? [] : model.rules.filter { rule in ids.contains(rule.id) }
    }

    private func unfilteredRow(_ id: UUID) -> RuleRow? {
        model.ruleRows(suggestions: [:]).first { $0.id == id }
    }

    func reveal(_ id: UUID) {
        guard let rule = model.rule(id: id) else { return }
        let application = blockKey(of: rule)
        if var separator = model.ruleSeparators.holder(for: rule) {
            if separator.isCollapsed { separator.isCollapsed = false; model.updateSeparator(separator) }
            collapsedApps.remove("\(separator.id.uuidString)/\(application)")
        }
        collapsedApps.remove(application)
        if model.isTopToBottom { collapsedApps = collapsedApps.filter { !$0.contains("ordered/\(application)#") } }
        if case .group(let g) = model.effectiveRulesScope, g != rule.groupID { model.rulesScope = .all }
        if case .smart(let list) = model.effectiveRulesScope, let row = unfilteredRow(id), !list.matches(row, changes: recentChangesMode) {
            model.rulesScope = .all
        }
        if !actionFilter.accepts(rule.action) { actionFilter = .all }
        if quickFilter != .none { quickFilter = .none }
        if !searchQuery.isEmpty, let row = unfilteredRow(id), !row.matches(search: searchQuery, in: model.ruleSearchScope) {
            model.searchText = ""
        }
        if selection != [id] { selection = [id] }
        scrollTarget = id
    }

    func toggleBlock(_ key: String) {
        collapsedApps.formSymmetricDifference([key])
    }

    func monitorApp(_ ref: AppRef) {
        model.navigate(to: .networkMonitor)
        model.monitorFocusApp = ref
    }

    func edit(_ ids: Set<UUID>) {
        let picked = orderedRules(ids)
        switch picked.count {
        case 0: return
        case 1: model.presentRuleEditor(editing: picked[0])
        default: bulkEdit = BulkEditRequest(ids: picked.map(\.id))
        }
    }

    func duplicate(_ ids: Set<UUID>) {
        let copies = orderedRules(ids).compactMap { model.duplicateRule($0.id)?.id }
        guard !copies.isEmpty else { return }
        selection = Set(copies)
    }

    func setEnabled(_ ids: Set<UUID>, _ enabled: Bool) {
        model.setRulesEnabled(orderedRules(ids).map(\.id), enabled)
    }

    func setPriority(_ ids: Set<UUID>, _ isPriority: Bool) {
        orderedRules(ids).forEach { model.setRulePriority($0.id, isPriority) }
    }

    func moveRules(_ ids: [UUID], to group: RuleGroup) {
        ids.forEach { model.moveRule($0, toGroup: group.id) }
    }

    func requestDelete(_ ids: Set<UUID>) {
        let doomed = orderedRules(ids).map(\.id)
        if !doomed.isEmpty { pendingDelete = DeleteRequest(ids: doomed) }
    }

    func performDelete(_ request: DeleteRequest) {
        guard model.deleteRules(request.ids) else { return }
        selection = selection.subtracting(request.ids)
    }

    func deleteTitle(_ request: DeleteRequest?) -> String {
        guard let ids = request?.ids else { return tr("Delete rules?") }
        if ids.count == 1, let only = model.rule(id: ids[0]) { return tr("Delete “\(model.ruleTitle(only))”?") }
        return tr("Delete \(ids.count) rules?")
    }
}
