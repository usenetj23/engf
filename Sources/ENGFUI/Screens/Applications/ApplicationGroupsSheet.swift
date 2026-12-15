import SwiftUI
import ENGFCore

struct ApplicationGroupsSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var initialSelection: UUID?
    @State private var selectedID: UUID?
    @State private var whereUsed: WhereUsedItem?
    @State private var pendingDelete: AppGroup?

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 0) {
                sidebar.frame(width: 210)
                Divider()
                detail.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .frame(width: 640, height: 440)
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
        .onAppear { if selectedID == nil { selectedID = initialSelection ?? model.appGroups.first?.id } }
        .confirmationDialog(pendingDelete.map { "Delete the group “\($0.name)”?" } ?? "", isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { group in
            let n = model.rules(targeting: group).count
            Button(n == 0 ? "Delete Group" : "Delete Group and \(n) \(n == 1 ? "Rule" : "Rules")", role: .destructive) { delete(group) }
            Button("Cancel", role: .cancel) {}
        } message: { group in
            Text(deleteMessage(group))
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(model.appGroups, selection: $selectedID) { group in
                HStack {
                    Label(group.name, systemImage: "square.stack.3d.up")
                    if !group.category.isEmpty { Text(group.category).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
                    Spacer()
                    Text("\(group.members.count)").foregroundStyle(.secondary).tabularNumbers()
                }
                .tag(group.id)
                .contextMenu { Button("Where Used…") { whereUsed = WhereUsedItem(title: group.name, target: ReferenceTarget.appGroup(group.id)) } }
            }
            .overlay {
                if model.appGroups.isEmpty {
                    EmptyState("No Groups", systemImage: "square.stack.3d.up", message: "Create a group to cover several applications with one rule.")
                }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Button { selectedID = model.addAppGroup(name: newGroupName()).id } label: { Image(systemName: "plus") }
                    .help("New Group").accessibilityLabel("New group")
                Button {
                    pendingDelete = model.appGroups.first { $0.id == selectedID }
                } label: { Image(systemName: "minus") }
                    .help("Delete Group").accessibilityLabel("Delete selected group")
                    .disabled(selectedID == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    private func newGroupName() -> String {
        let names = Set(model.appGroups.map(\.name))
        if !names.contains("New Group") { return "New Group" }
        var n = 2
        while names.contains("New Group \(n)") { n += 1 }
        return "New Group \(n)"
    }

    @ViewBuilder private var detail: some View {
        if let group = model.appGroups.first(where: { $0.id == selectedID }) {
            GroupDetail(group: group)
                .id(group.id)
        } else {
            EmptyState("No Group Selected", systemImage: "square.stack.3d.up", message: "Select a group to rename it or change its applications.")
        }
    }

    private func deleteMessage(_ group: AppGroup) -> String {
        let n = model.rules(targeting: group).count
        return n == 0
            ? "The applications in it are not affected."
            : "\(n) \(n == 1 ? "rule targets" : "rules target") this group and can’t match anything without it, so \(n == 1 ? "it is" : "they are") deleted with the group. The applications themselves are not affected."
    }

    private func delete(_ group: AppGroup) {
        let index = model.appGroups.firstIndex { $0.id == group.id }
        guard model.deleteAppGroup(group.id, deletingRules: true) else { return }
        if selectedID == group.id {
            let remaining = model.appGroups
            selectedID = remaining.indices.contains(index ?? 0) ? remaining[index ?? 0].id : remaining.last?.id
        }
    }
}

private struct GroupDetail: View {
    @Environment(AppModel.self) private var model
    let group: AppGroup
    @State private var name: String
    @State private var category: String
    @State private var tagsText: String
    @State private var whereUsed: WhereUsedItem?
    @FocusState private var nameFocused: Bool
    @FocusState private var labelFocused: Bool

    init(group: AppGroup) {
        self.group = group
        _name = State(initialValue: group.name)
        _category = State(initialValue: group.category)
        _tagsText = State(initialValue: group.tags.joined(separator: ", "))
    }

    var body: some View {
        let current = model.appGroups.first { $0.id == group.id } ?? group
        let candidates = model.applications().map(\.app).filter { !current.contains($0) }
            .sorted { a, b in
                let names = a.name.localizedStandardCompare(b.name)
                return names == .orderedSame ? a.path < b.path : names == .orderedAscending
            }
        let shared = Set(Dictionary(grouping: candidates, by: \.name).filter { $0.value.count > 1 }.keys)

        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            TextField("Group name", text: $name)
                .textFieldStyle(.roundedBorder)
                .font(.title3.weight(.semibold))
                .focused($nameFocused)
                .onSubmit { commitName() }
                .onChange(of: nameFocused) { if !nameFocused { commitName() } }
                .onDisappear { commitName() }
            HStack(spacing: Theme.Spacing.s) {
                TextField("Category", text: $category, prompt: Text("Category"))
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 170)
                    .focused($labelFocused)
                    .onSubmit { commitLabels() }
                    .help("A free label to sort groups, for example Browsers or Development")
                TextField("Tags", text: $tagsText, prompt: Text("Tags, separated by commas"))
                    .textFieldStyle(.roundedBorder)
                    .focused($labelFocused)
                    .onSubmit { commitLabels() }
                    .infoHelp("A rule can name a tag and then covers every program of every group with that tag.",
                              more: "Tags are free labels. In the rule editor, choose Tag under Applies to and pick one: the rule covers every program of every group that carries it, now and later. A group's own schedule still applies to its programs. Tags are lower case, at most \(AppGroup.maxTags) per group.")
                Menu("Where Used") {
                    ForEach(current.tags, id: \.self) { tag in
                        Button(tag) { whereUsed = WhereUsedItem(title: "Tag \(tag)", target: ReferenceTarget.tag(tag)) }
                    }
                }
                .menuStyle(.button).fixedSize()
                .disabled(current.tags.isEmpty)
                .help("Rules that name one of this group's tags")
            }
            .onChange(of: labelFocused) { if !labelFocused { commitLabels() } }
            .onDisappear { commitLabels() }
            MachineScopeToggle(machineID: current.machineID) { id in var g = current; g.machineID = id; model.updateAppGroup(g) }

            if !model.schedules.isEmpty || current.scheduleID != nil {
                SchedulePicker(title: "Rules for this group apply", selection: Binding(
                    get: { current.scheduleID },
                    set: { id in
                        var next = current
                        next.scheduleID = id
                        model.updateAppGroup(next)
                    }))
                    .fixedSize()
            }

            HStack {
                Text("Applications").font(.egSectionTitle)
                Spacer()
                Menu {
                    if candidates.isEmpty {
                        Text("No other applications seen")
                    } else {
                        ForEach(candidates) { app in
                            Button { add(app) } label: {
                                Text(shared.contains(app.name) ? "\(app.name) (\((app.path as NSString).deletingLastPathComponent))" : app.name)
                            }
                        }
                    }
                } label: {
                    Label("Add Application", systemImage: "plus")
                }
                .menuStyle(.button)
                .fixedSize()
                .disabled(candidates.isEmpty)
            }

            List {
                ForEach(current.members.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }, id: \.self) { member in
                    HStack(spacing: Theme.Spacing.s) {
                        AppIconTile(ref: member, size: 22)
                        VStack(alignment: .leading, spacing: 0) {
                            Text(member.name)
                            if let id = member.bundleID ?? member.path {
                                Text(id).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                            }
                        }
                        Spacer()
                        Button { remove(member) } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless)
                            .help("Remove from Group")
                            .accessibilityLabel("Remove \(member.name) from group")
                    }
                }
            }
            .overlay {
                if current.members.isEmpty {
                    EmptyState("No Applications", systemImage: "square.grid.2x2", message: "Add applications that this group should cover.")
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous).strokeBorder(Theme.hairline.opacity(0.6)))
        }
        .padding(Theme.Spacing.l)
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
    }

    private func commitLabels() {
        let tags = tagsText.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isNewline }).map(String.init)
        model.setAppGroup(group.id, category: category, tags: tags)
        guard let stored = model.appGroups.first(where: { $0.id == group.id }) else { return }
        category = stored.category
        tagsText = stored.tags.joined(separator: ", ")
    }

    private func commitName() {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var g = model.appGroups.first(where: { $0.id == group.id }) else { return }
        if trimmed.isEmpty { name = g.name; return }
        guard trimmed != g.name else { return }
        g.name = trimmed
        model.updateAppGroup(g)
    }

    private func add(_ app: AppIdentity) {
        guard var g = model.appGroups.first(where: { $0.id == group.id }), !g.contains(app) else { return }
        g.members.append(app.ref())
        model.updateAppGroup(g)
    }

    private func remove(_ member: AppRef) {
        guard var g = model.appGroups.first(where: { $0.id == group.id }) else { return }
        g.members.removeAll { $0 == member }
        model.updateAppGroup(g)
    }
}

#Preview("Application Groups") { ApplicationGroupsSheet().environment(AppModel.preview) }
