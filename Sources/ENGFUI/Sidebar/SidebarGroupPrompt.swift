import SwiftUI
import ENGFCore

enum SidebarGroupPrompt: Identifiable {
    case newRuleGroup
    case rename(RuleGroup)
    case newAppGroup

    var id: String {
        switch self {
        case .newRuleGroup: "new"
        case .newAppGroup: "new-app-group"
        case .rename(let group): group.id.uuidString
        }
    }

    var title: String {
        switch self {
        case .newRuleGroup: tr("New Rule Group")
        case .newAppGroup: tr("New Application Group")
        case .rename: tr("Rename Group")
        }
    }

    var confirmTitle: String {
        if case .rename = self { return tr("Rename") }
        return tr("Create")
    }

    var initialName: String {
        if case .rename(let group) = self { return group.title }
        return ""
    }

    static func acceptedName(_ typed: String) -> String? {
        let name = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }

    static func deletionMessage(ruleCount: Int, isSubscribed: Bool = false) -> String {
        if isSubscribed { return tr("This also deletes its rules and its blocklist, and eNGF stops downloading it. This can't be undone.") }
        if ruleCount == 0 { return tr("The group is empty. This can't be undone.") }
        return tr("This also deletes its \(ruleCount) rules. This can't be undone.")
    }
}

struct SidebarGroupDialogs: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var prompt: SidebarGroupPrompt?
    @Binding var nameDraft: String
    @Binding var groupToDelete: RuleGroup?
    let commit: (SidebarGroupPrompt) -> Void

    func body(content: Content) -> some View {
        content
            .alert(prompt?.title ?? "", isPresented: isPresented($prompt), presenting: prompt) { shown in
                TextField(tr("Group name"), text: $nameDraft)
                Button(shown.confirmTitle) { commit(shown) }
                Button(tr("Cancel"), role: .cancel) {}
            }
            .confirmationDialog(tr("Delete the group “\(groupToDelete?.title ?? "")”?"), isPresented: isPresented($groupToDelete),
                                titleVisibility: .visible, presenting: groupToDelete) { group in
                Button(tr("Delete Group and Its Rules"), role: .destructive) { delete(group) }
                Button(tr("Cancel"), role: .cancel) {}
            } message: { group in
                Text(SidebarGroupPrompt.deletionMessage(ruleCount: model.rules.count(where: { $0.groupID == group.id }),
                                                        isSubscribed: model.ruleSubscription(ofGroup: group.id) != nil))
            }
    }

    private func delete(_ group: RuleGroup) {
        guard model.deleteGroup(group.id) else { return }
        if case .group(let shown) = model.rulesScope, shown == group.id { model.rulesScope = .all }
    }

    private func isPresented<Value>(_ value: Binding<Value?>) -> Binding<Bool> {
        Binding(get: { value.wrappedValue != nil }, set: { shown in if !shown { value.wrappedValue = nil } })
    }
}
