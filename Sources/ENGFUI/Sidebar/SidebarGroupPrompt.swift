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
        case .newRuleGroup: "New Rule Group"
        case .newAppGroup: "New Application Group"
        case .rename: "Rename Group"
        }
    }

    var confirmTitle: String {
        if case .rename = self { return "Rename" }
        return "Create"
    }

    var initialName: String {
        if case .rename(let group) = self { return group.name }
        return ""
    }

    static func acceptedName(_ typed: String) -> String? {
        let name = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }

    static func deletionMessage(ruleCount: Int, isSubscribed: Bool = false) -> String {
        if isSubscribed { return "This also deletes its rules and its blocklist, and eNGF stops downloading it. This can't be undone." }
        if ruleCount == 0 { return "The group is empty. This can't be undone." }
        let noun = ruleCount == 1 ? "rule" : "rules"
        return "This also deletes its \(ruleCount) \(noun). This can't be undone."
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
                TextField("Group name", text: $nameDraft)
                Button(shown.confirmTitle) { commit(shown) }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog("Delete the group “\(groupToDelete?.name ?? "")”?", isPresented: isPresented($groupToDelete),
                                titleVisibility: .visible, presenting: groupToDelete) { group in
                Button("Delete Group and Its Rules", role: .destructive) { delete(group) }
                Button("Cancel", role: .cancel) {}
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
