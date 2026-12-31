import SwiftUI
import ENGFCore

struct AppGroupEditor: View {
    @Environment(AppModel.self) private var model
    let group: AppGroup
    @State private var whereUsed: WhereUsedItem?

    private var stored: AppGroup? { model.appGroups.first { $0.id == group.id } }

    var body: some View {
        let current = stored ?? group
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            CommittedTextField(tr("Group name"), value: current.name) { name in edit { $0.name = name } }
                .textFieldStyle(.roundedBorder)
                .font(.title3.weight(.semibold))
            AppGroupLabelFields(group: current, whereUsed: $whereUsed)
            MachineScopeToggle(machineID: current.machineID) { id in edit { $0.machineID = id } }
            if !model.schedules.isEmpty || current.scheduleID != nil {
                SchedulePicker(title: tr("Rules for this group apply"),
                               selection: Binding(get: { current.scheduleID }, set: { id in edit { $0.scheduleID = id } }))
                    .fixedSize()
            }
            AppGroupMembers(group: current, add: { app in edit { $0 = $0.including(app, true) } },
                            remove: { member in edit { $0.members.removeAll { $0 == member } } })
        }
        .padding(Theme.Spacing.l)
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
    }

    private func edit(_ change: (inout AppGroup) -> Void) {
        guard var next = stored else { return }
        change(&next)
        model.updateAppGroup(next)
    }
}

private struct AppGroupLabelFields: View {
    @Environment(AppModel.self) private var model
    let group: AppGroup
    @Binding var whereUsed: WhereUsedItem?
    @State private var category: String
    @State private var tagsText: String
    @FocusState private var isEditing: Bool

    init(group: AppGroup, whereUsed: Binding<WhereUsedItem?>) {
        self.group = group
        _whereUsed = whereUsed
        _category = State(initialValue: group.category)
        _tagsText = State(initialValue: group.tags.joined(separator: ", "))
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            TextField(tr("Category"), text: $category, prompt: Text(tr("Category")))
                .textFieldStyle(.roundedBorder)
                .frame(width: 170)
                .focused($isEditing)
                .onSubmit(commit)
                .help(tr("A free label to sort groups, for example Browsers or Development"))
            TextField(tr("Tags"), text: $tagsText, prompt: Text(tr("Tags, separated by commas")))
                .textFieldStyle(.roundedBorder)
                .focused($isEditing)
                .onSubmit(commit)
                .infoHelp(tr("A rule can name a tag and then covers every program of every group with that tag."),
                          more: tr("Tags are free labels. In the rule editor, choose Tag under Applies to and pick one: the rule covers every program of every group that carries it, now and later. A group's own schedule still applies to its programs. Tags are lower case, at most \(AppGroup.maxTags) per group."))
            Menu(tr("Where Used")) {
                ForEach(group.tags, id: \.self) { tag in
                    Button(tag) { whereUsed = WhereUsedItem(title: tr("Tag \(tag)"), target: ReferenceTarget.tag(tag)) }
                }
            }
            .menuStyle(.button)
            .fixedSize()
            .disabled(group.tags.isEmpty)
            .help(tr("Rules that name one of this group's tags"))
        }
        .onChange(of: isEditing) { if !isEditing { commit() } }
        .onDisappear(perform: commit)
    }

    private func commit() {
        model.setAppGroup(group.id, category: category, tags: AppGroup.typedTags(tagsText))
        guard let saved = model.appGroups.first(where: { $0.id == group.id }) else { return }
        category = saved.category
        tagsText = saved.tags.joined(separator: ", ")
    }
}

private struct AppGroupMembers: View {
    @Environment(AppModel.self) private var model
    let group: AppGroup
    let add: (AppIdentity) -> Void
    let remove: (AppRef) -> Void

    var body: some View {
        let candidates = AppGroupSheetLogic.candidates(model.applications().map(\.app), outside: group)
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous)
        HStack {
            Text(tr("Applications")).font(.egSectionTitle)
            Spacer()
            Menu {
                if candidates.isEmpty { Text(tr("No other applications seen")) }
                ForEach(Array(zip(candidates, AppGroupSheetLogic.menuTitles(candidates))), id: \.0.id) { app, title in
                    Button { addIfNew(app) } label: { Text(title) }
                }
            } label: {
                Label(tr("Add Application"), systemImage: "plus")
            }
            .menuStyle(.button)
            .fixedSize()
            .disabled(candidates.isEmpty)
        }
        List {
            ForEach(group.members.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }, id: \.self) { member in
                AppGroupMemberRow(member: member) { remove(member) }
            }
        }
        .overlay {
            if group.members.isEmpty {
                EmptyState(tr("No Applications"), systemImage: "square.grid.2x2", message: tr("Add applications that this group should cover."))
            }
        }
        .clipShape(shape)
        .overlay(shape.strokeBorder(Theme.hairline.opacity(0.6)))
    }

    private func addIfNew(_ app: AppIdentity) {
        guard let saved = model.appGroups.first(where: { $0.id == group.id }), !saved.contains(app) else { return }
        add(app)
    }
}

private struct AppGroupMemberRow: View {
    let member: AppRef
    let remove: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            AppIconTile(ref: member, size: 22)
            VStack(alignment: .leading, spacing: 0) {
                Text(member.name)
                if let detail = member.bundleID ?? member.path {
                    Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
            }
            Spacer()
            Button(action: remove) { Image(systemName: "minus.circle") }
                .buttonStyle(.borderless)
                .help(tr("Remove from Group"))
                .accessibilityLabel(tr("Remove \(member.name) from group"))
        }
    }
}
