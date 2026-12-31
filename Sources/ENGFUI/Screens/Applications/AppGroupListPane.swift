import SwiftUI
import ENGFCore

struct AppGroupListPane: View {
    @Environment(AppModel.self) private var model
    @Binding var selection: UUID?
    @Binding var whereUsed: WhereUsedItem?
    let deleteSelected: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            List(model.appGroups, selection: $selection) { group in
                AppGroupListRow(group: group)
                    .tag(group.id)
                    .contextMenu {
                        Button(tr("Where Used…")) { whereUsed = WhereUsedItem(title: group.name, target: ReferenceTarget.appGroup(group.id)) }
                    }
            }
            .overlay {
                if model.appGroups.isEmpty {
                    EmptyState(tr("No Groups"), systemImage: "square.stack.3d.up", message: tr("Create a group to cover several applications with one rule."))
                }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Button(action: addGroup) { Image(systemName: "plus") }
                    .help(tr("New Group"))
                    .accessibilityLabel(tr("New group"))
                Button(action: deleteSelected) { Image(systemName: "minus") }
                    .help(tr("Delete Group"))
                    .accessibilityLabel(tr("Delete selected group"))
                    .disabled(selection == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    private func addGroup() {
        selection = model.addAppGroup(name: AppGroupSheetLogic.freshName(among: model.appGroups)).id
    }
}

private struct AppGroupListRow: View {
    let group: AppGroup

    var body: some View {
        HStack {
            Label(group.name, systemImage: "square.stack.3d.up")
            if !group.category.isEmpty {
                Text(group.category).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Text(Formatting.count(group.members.count)).foregroundStyle(.secondary).tabularNumbers()
        }
    }
}
