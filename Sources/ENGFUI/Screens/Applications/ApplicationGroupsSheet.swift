import SwiftUI
import ENGFCore

struct ApplicationGroupsSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var initialSelection: UUID?
    @State private var selectedID: UUID?
    @State private var whereUsed: WhereUsedItem?
    @State private var deleting: AppGroup?

    var body: some View {
        let selected = model.appGroups.first { $0.id == selectedID }
        VStack(spacing: 0) {
            HStack(spacing: 0) {
                AppGroupListPane(selection: $selectedID, whereUsed: $whereUsed) { deleting = selected }
                    .frame(width: 210)
                Divider()
                Group {
                    if let selected {
                        AppGroupEditor(group: selected).id(selected.id)
                    } else {
                        EmptyState(tr("No Group Selected"), systemImage: "square.stack.3d.up", message: tr("Select a group to rename it or change its applications."))
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            Divider()
            HStack {
                Spacer()
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 440)
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
        .onAppear { selectedID = selectedID ?? initialSelection ?? model.appGroups.first?.id }
        .modifier(AppGroupDeletionDialog(group: $deleting, selection: $selectedID))
    }
}

private struct AppGroupDeletionDialog: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var group: AppGroup?
    @Binding var selection: UUID?

    func body(content: Content) -> some View {
        content.confirmationDialog(group.map { tr("Delete the group “\($0.name)”?") } ?? "",
                                   isPresented: $group.isPresent(),
                                   titleVisibility: .visible, presenting: group) { group in
            let rules = model.rules(targeting: group).count
            Button(AppGroupSheetLogic.deleteButton(rules: rules), role: .destructive) { delete(group) }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { group in
            Text(AppGroupSheetLogic.deleteMessage(rules: model.rules(targeting: group).count))
        }
    }

    private func delete(_ group: AppGroup) {
        let place = model.appGroups.firstIndex { $0.id == group.id }
        guard model.deleteAppGroup(group.id, deletingRules: true), selection == group.id else { return }
        selection = AppGroupSheetLogic.selectionAfterDeleting(at: place, remaining: model.appGroups)
    }
}

#Preview("Application Groups") { ApplicationGroupsSheet().environment(AppModel.preview) }
