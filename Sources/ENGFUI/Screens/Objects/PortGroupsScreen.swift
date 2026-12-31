import SwiftUI
import ENGFCore

struct PortGroupsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selectedID: UUID?
    @State private var whereUsed: WhereUsedItem?
    @State private var pendingDelete: PortGroup?

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 240)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.portGroups.title)
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
        .navigationSubtitle(tr("\(model.portGroups.count) groups"))
        .onAppear { if selectedID == nil { selectedID = model.portGroups.first?.id } }
        .confirmationDialog(pendingDelete.map { tr("Delete the group “\($0.name)”?") } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { group in
            let n = model.rules(targetingPortGroup: group.id).count
            Button(n == 0 ? tr("Delete Group") : tr("Delete Group and \(n) Rules"), role: .destructive) {
                guard model.deletePortGroup(group.id, deletingRules: true) else { return }
                selectedID = model.portGroups.first?.id
            }
            Button(tr("Cancel"), role: .cancel) {}
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(model.portGroups, selection: $selectedID) { group in
                HStack {
                    Label(group.name, systemImage: "rectangle.connected.to.line.below")
                    Spacer()
                    Text("\(group.entries.count)").foregroundStyle(.secondary).tabularNumbers()
                }
                .tag(group.id)
                .contextMenu { Button(tr("Where Used…")) { whereUsed = WhereUsedItem(title: group.name, target: ReferenceTarget.portGroup(group.id)) } }
            }
            .overlay {
                if model.portGroups.isEmpty { EmptyState(tr("No Port Groups"), systemImage: "rectangle.connected.to.line.below", message: "") }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Button { selectedID = model.addPortGroup(name: newName()).id } label: { Image(systemName: "plus") }
                    .help(tr("New Port Group")).accessibilityLabel(tr("New group"))
                Button { pendingDelete = model.portGroups.first { $0.id == selectedID } } label: { Image(systemName: "minus") }
                    .help(tr("Delete Group")).accessibilityLabel(tr("Delete selected group"))
                    .disabled(selectedID == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        if let group = model.portGroups.first(where: { $0.id == selectedID }) {
            PortGroupDetail(group: group).id(group.id)
        } else {
            EmptyState(tr("No Group Selected"), systemImage: "rectangle.connected.to.line.below", message: "")
        }
    }

    private func newName() -> String {
        let names = Set(model.portGroups.map(\.name))
        if !names.contains(tr("New Port Group")) { return tr("New Port Group") }
        var n = 2
        while names.contains(tr("New Port Group \(n)")) { n += 1 }
        return tr("New Port Group \(n)")
    }
}
