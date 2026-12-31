import SwiftUI
import ENGFCore

struct HostGroupsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var whereUsed: WhereUsedItem?
    @State private var pendingDelete: HostGroup?
    @State private var search = ""

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 320)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.hostGroups.title)
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
        .navigationSubtitle(tr("\(model.hostGroups.count) objects"))
        .onAppear { if model.selectedHostGroupID == nil { model.selectedHostGroupID = model.hostGroups.first?.id } }
        .confirmationDialog(pendingDelete.map { tr("Delete “\($0.name)”?") } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { object in
            let n = model.rules(targetingHostGroup: object.id).count
            Button(n == 0 ? tr("Delete") : tr("Delete and \(n) Rules"), role: .destructive) {
                guard model.deleteHostGroup(object.id, deletingRules: true) else { return }
                model.selectedHostGroupID = model.hostGroups.first?.id
            }
            Button(tr("Cancel"), role: .cancel) {}
        }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            TextField(tr("Search objects"), text: $search, prompt: Text(tr("Search")))
                .labelsHidden().textFieldStyle(.roundedBorder).padding(Theme.Spacing.s)
            List(selection: Bindable(model).selectedHostGroupID) {
                ForEach(HostGroup.Kind.allCases, id: \.self) { kind in
                    let objects = model.hostGroups.filter { $0.kind == kind && matches($0) }
                    DisclosureGroup {
                        ForEach(objects) { object in
                            HStack {
                                Label(object.name, systemImage: symbol(kind))
                                Spacer()
                                Text(summary(object)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                                usedMark(object)
                            }
                            .tag(object.id)
                            .contextMenu { Button(tr("Where Used…")) { whereUsed = WhereUsedItem(title: object.name, target: ReferenceTarget.hostGroup(object.id)) } }
                        }
                    } label: {
                        Text("\(kind.plural) (\(objects.count))").font(.callout.weight(.semibold))
                    }
                }
            }
            .overlay {
                if model.hostGroups.isEmpty { EmptyState(tr("No Objects"), systemImage: "rectangle.3.group", message: "") }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Menu {
                    ForEach(HostGroup.Kind.allCases, id: \.self) { kind in
                        Button(kind.title, systemImage: symbol(kind)) {
                            let made = model.addHostGroup(name: newName(kind), kind: kind)
                            if model.hostGroups.contains(where: { $0.id == made.id }) { model.selectedHostGroupID = made.id }
                        }
                    }
                } label: { Image(systemName: "plus") }
                    .menuStyle(.borderlessButton).fixedSize()
                    .help(tr("New Object")).accessibilityLabel(tr("New object"))
                Button { pendingDelete = model.hostGroups.first { $0.id == model.selectedHostGroupID } } label: { Image(systemName: "minus") }
                    .help(tr("Delete Object")).accessibilityLabel(tr("Delete selected object"))
                    .disabled(model.selectedHostGroupID == nil)
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        if let object = model.hostGroups.first(where: { $0.id == model.selectedHostGroupID }) {
            if object.kind == .group || object.kind == .application {
                HostGroupDetail(group: object).id(object.id)
            } else {
                NetworkObjectDetail(object: object).id(object.id)
            }
        } else {
            EmptyState(tr("No Object Selected"), systemImage: "rectangle.3.group", message: "")
        }
    }

    private func matches(_ object: HostGroup) -> Bool {
        search.isEmpty || object.name.localizedCaseInsensitiveContains(search) || object.entries.contains { $0.localizedCaseInsensitiveContains(search) }
    }

    private func symbol(_ kind: HostGroup.Kind) -> String {
        switch kind { case .group: "rectangle.3.group"; case .host: "desktopcomputer"; case .network: "network"; case .range: "arrow.left.and.right"; case .application: "app.connected.to.app.below.fill" }
    }

    private func summary(_ object: HostGroup) -> String {
        object.kind == .group || object.kind == .application ? "\(object.entries.count)" : (object.entries.first ?? "")
    }

    @ViewBuilder private func usedMark(_ object: HostGroup) -> some View {
        let n = model.rules(targetingHostGroup: object.id).count
        if n > 0 {
            Circle().fill(Theme.allowed).frame(width: 7, height: 7).help(tr("Used by \(n) rules"))
                .accessibilityLabel(tr("Used by \(n) rules"))
        }
    }

    private func newName(_ kind: HostGroup.Kind) -> String {
        let names = Set(model.hostGroups.map(\.name))
        let base = switch kind {
        case .group: tr("New Host Group")
        case .host: tr("New Host")
        case .network: tr("New Network")
        case .range: tr("New Range")
        case .application: tr("New Own Application")
        }
        if !names.contains(base) { return base }
        var n = 2
        while names.contains("\(base) \(n)") { n += 1 }
        return "\(base) \(n)"
    }
}

struct NetworkObjectDetail: View {
    @Environment(AppModel.self) private var model
    let object: HostGroup
    @State private var name: String
    @State private var value: String
    @State private var problem: String?
    @State private var foundNames: [AppModel.DeviceName]?
    @FocusState private var focused: Bool

    init(object: HostGroup) {
        self.object = object
        _name = State(initialValue: object.name)
        _value = State(initialValue: object.entries.first ?? "")
    }

    private var current: HostGroup { model.hostGroups.first { $0.id == object.id } ?? object }

    var body: some View {
        Form {
            Section {
                HStack {
                    TextField(tr("Name"), text: $name).focused($focused).onSubmit(commit)
                    if object.kind == .host { DeviceNameButton(address: address, names: $foundNames) }
                }
                DeviceNameRows(names: $foundNames) { name = $0; commit() }
                LabeledContent(tr("Type"), value: object.kind.title)
                TextField(valueTitle, text: $value, prompt: Text(prompt)).font(.egMono).autocorrectionDisabled().onSubmit(commit)
                if let problem { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
                if let covered = HostGroup.addressCount(of: value) {
                    LabeledContent(tr("Covers"), value: covered < 1e9 ? tr("\(Int(covered)) addresses") : tr("Over a billion"))
                }
            }
            Section(tr("Used by")) {
                let rules = model.rules(targetingHostGroup: object.id)
                if rules.isEmpty {
                    Text(tr("No rules use this object")).foregroundStyle(.secondary)
                } else {
                    ForEach(rules) { rule in
                        Button(model.ruleTitle(rule)) { model.showRule(rule.id) }.buttonStyle(.link)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onChange(of: focused) { if !focused { commit() } }
        .onChange(of: value) { foundNames = nil }
        .onDisappear { commit() }
    }

    private var address: String { value.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var valueTitle: String {
        switch object.kind { case .host: tr("Address or name"); case .network: tr("Network"); case .range: tr("Range"); case .group, .application: tr("Entries") }
    }

    private var prompt: String {
        switch object.kind {
        case .host: tr("203.0.113.5 or example.com")
        case .network: "10.0.0.0/24"
        case .range: "10.0.0.5-10.0.0.40"
        case .group, .application: ""
        }
    }

    private func commit() {
        var updated = current
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedName.isEmpty { updated.name = trimmedName } else { name = updated.name }
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if text.isEmpty {
            updated.entries = []
            problem = nil
        } else {
            updated.entries = [text]
            guard updated.isWellFormed else {
                problem = switch object.kind {
                case .group: tr("“\(text)” is not a valid host group.")
                case .host: tr("“\(text)” is not a valid host.")
                case .network: tr("“\(text)” is not a valid network.")
                case .range: tr("“\(text)” is not a valid range.")
                case .application: tr("“\(text)” is not a valid own application.")
                }
                value = current.entries.first ?? ""
                updated.entries = current.entries
                model.updateHostGroup(updated)
                return
            }
            problem = nil
        }
        model.updateHostGroup(updated)
    }
}
