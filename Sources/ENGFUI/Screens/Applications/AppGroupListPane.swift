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
                        Button("Where Used…") { whereUsed = WhereUsedItem(title: group.name, target: ReferenceTarget.appGroup(group.id)) }
                    }
            }
            .overlay {
                if model.appGroups.isEmpty {
                    EmptyState("No Groups", systemImage: "square.stack.3d.up", message: "Create a group to cover several applications with one rule.")
                }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Button(action: addGroup) { Image(systemName: "plus") }
                    .help("New Group")
                    .accessibilityLabel("New group")
                Button(action: deleteSelected) { Image(systemName: "minus") }
                    .help("Delete Group")
                    .accessibilityLabel("Delete selected group")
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
            Text("\(group.members.count)").foregroundStyle(.secondary).tabularNumbers()
        }
    }
}
