import ENGFCore
import SwiftUI

extension RulesScreen {
    @ViewBuilder
    func ruleMenu(for ids: Set<UUID>) -> some View {
        let chosen = orderedRules(ids)
        if !chosen.isEmpty {
            scannerItems(chosen)
            approvalItems(chosen)
            if chosen.count == 1 {
                Button(tr("Show in Network Monitor"), systemImage: "binoculars") { model.showInMonitor(rule: chosen[0].id) }
            }
            NetworkObjectsItem(drafts: chosen.compactMap { rule in
                AppModel.objectEntry(for: rule.condition.server).map { model.objectDraft($0, name: rule.isNamedForAnyApp ? rule.name : nil) }
            })
            let editable = !chosen.contains(where: model.isBuiltIn)
            if editable {
                Button(chosen.count == 1 ? tr("Edit…") : tr("Edit \(chosen.count) Rules…"), systemImage: "pencil") { edit(ids) }
            }
            Button(tr("Duplicate"), systemImage: "plus.square.on.square", action: { duplicate(ids) })
            Menu(chosen.count == 1 ? tr("Export") : tr("Export \(chosen.count) Rules"), systemImage: "square.and.arrow.up") {
                Button(tr("Save to File…"), systemImage: "doc") { exportRules(only: Set(chosen.map(\.id))) }
                Button(tr("Copy as JSON"), systemImage: "doc.on.clipboard") { copyRulesJSON(chosen) }
            }
            Divider()
            stateItems(chosen, ids: ids, editable: editable)
            if editable {
                groupMenu(chosen)
                Divider()
                Button(tr("Delete…"), systemImage: "trash", role: .destructive, action: { requestDelete(ids) })
            } else if model.changedBuiltInRuleCount > 0 {
                Divider()
                Button(tr("Restore Built-in Rules"), systemImage: "arrow.counterclockwise") { model.restoreBuiltInRules() }
            }
        }
        blocklistMenu(for: ids)
    }

    @ViewBuilder
    private func scannerItems(_ chosen: [Rule]) -> some View {
        if chosen.allSatisfy({ $0.groupID == Scanners.groupID }) {
            Button(tr("Block for 24 Hours"), systemImage: "clock") { chosen.forEach { model.setScannerBlock($0.id, .temporary(86_400)) } }
            Button(tr("Block Permanently"), systemImage: "hand.raised") { chosen.forEach { model.setScannerBlock($0.id, .permanent) } }
            Button(tr("Never Block"), systemImage: "hand.raised.slash") { chosen.forEach { model.setScannerBlock($0.id, .never) } }
            Divider()
        }
    }

    @ViewBuilder
    private func approvalItems(_ chosen: [Rule]) -> some View {
        let unapproved = chosen.filter(\.isUnapproved)
        if !unapproved.isEmpty {
            Button(unapproved.count == 1 ? tr("Approve") : tr("Approve \(unapproved.count) Rules"), systemImage: "checkmark.seal") {
                unapproved.forEach { model.approveRule($0.id) }
            }
            Divider()
        }
    }

    @ViewBuilder
    private func stateItems(_ chosen: [Rule], ids: Set<UUID>, editable: Bool) -> some View {
        let anyOff = chosen.contains { !$0.isEnabled }
        let anyOn = chosen.contains(where: \.isEnabled)
        if anyOff { Button(tr("Turn On"), systemImage: "checkmark.circle", action: { setEnabled(ids, true) }) }
        if anyOn { Button(tr("Turn Off"), systemImage: "poweroff", action: { setEnabled(ids, false) }) }
        if editable, !model.isTopToBottom, chosen.contains(where: { !$0.isPriority }) { Button(tr("Set as Priority Rule"), systemImage: "arrow.up.to.line") { setPriority(ids, true) } }
        if editable, !model.isTopToBottom, chosen.contains(where: { $0.isPriority }) { Button(tr("Clear Priority"), systemImage: "arrow.down.to.line") { setPriority(ids, false) } }
    }

    private func groupMenu(_ chosen: [Rule]) -> some View {
        Menu(tr("Move to Group"), systemImage: "folder") {
            ForEach(model.groups) { target in
                Button(target.name, action: { moveRules(chosen.map(\.id), to: target) })
                    .disabled(!chosen.contains { $0.groupID != target.id })
            }
        }
    }

    @ViewBuilder
    func blocklistMenu(for ids: Set<UUID>) -> some View {
        ForEach(model.blocklists.filter { ids.contains($0.id) }) { list in
            Button(tr("Open “\(list.name)” in Blocklists"), systemImage: "shield.lefthalf.filled") {
                model.selectedBlocklistID = list.id
                model.navigate(to: .blocklists)
            }
            Button(list.isEnabled ? tr("Turn “\(list.name)” Off") : tr("Turn “\(list.name)” On"),
                   systemImage: list.isEnabled ? "poweroff" : "checkmark.circle") {
                model.toggleBlocklist(list.id, by: .window)
            }
            if case .remote = list.source {
                Button(tr("Update “\(list.name)” Now"), systemImage: "arrow.clockwise") { model.refreshBlocklistReportingErrors(list.id) }
            }
        }
    }
}
