import SwiftUI
import AppKit
import ENGFCore

struct HostGroupDetail: View {
    @Environment(AppModel.self) private var model
    let group: HostGroup
    @State private var name: String
    @State private var draft = ""
    @State private var search = ""
    @State private var selection: Set<String> = []
    @State private var rejected: [String] = []
    @State private var portsText = ""
    @State private var portsRejected: [String] = []
    @FocusState private var nameFocused: Bool
    @FocusState private var portsFocused: Bool

    private struct Entry: Identifiable {
        let id: String
        var kind: HostGroup.EntryKind? { HostGroup.kind(of: id) }
    }

    init(group: HostGroup) {
        self.group = group
        _name = State(initialValue: group.name)
        _portsText = State(initialValue: group.ports.joined(separator: ", "))
    }

    var body: some View {
        let current = model.hostGroups.first { $0.id == group.id } ?? group
        let entries = current.entries.filter { search.isEmpty || $0.localizedCaseInsensitiveContains(search) }.map { Entry(id: $0) }

        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            TextField("Group name", text: $name)
                .textFieldStyle(.roundedBorder)
                .font(.title3.weight(.semibold))
                .focused($nameFocused)
                .onSubmit { commitName() }
                .onChange(of: nameFocused) { if !nameFocused { commitName() } }
                .onDisappear { commitName() }
            MachineScopeToggle(machineID: current.machineID) { id in var g = current; g.machineID = id; model.updateHostGroup(g) }

            if current.kind == .application {
                TextField("Ports", text: $portsText, prompt: Text("Ports, for example 443, tcp:8443, 5060-5061/udp, https"))
                    .textFieldStyle(.roundedBorder)
                    .font(.egMono)
                    .autocorrectionDisabled()
                    .focused($portsFocused)
                    .onSubmit { commitPorts() }
                    .onChange(of: portsFocused) { if !portsFocused { commitPorts() } }
                    .infoHelp("The ports this application uses. Empty means any port.",
                              more: "A rule that uses this object matches a connection to one of the servers below on one of these ports. Write a port, a range (8000-8100), a service name (https) and optionally the protocol (tcp:8443 or 5060/udp). The servers are names or domains (*.example.com includes subdomains) or addresses. The protocol eNGF identifies from a connection's first bytes is known only after the connection is decided, so it is not a condition here.")
                if !portsRejected.isEmpty {
                    Text("Not added: \(portsRejected.prefix(3).joined(separator: ", "))")
                        .font(.caption).foregroundStyle(Theme.attention)
                }
            }
            if current.kind == .application { BytePatternsEditor(groupID: current.id) }
            HStack(spacing: Theme.Spacing.s) {
                TextField("New entry", text: $draft, prompt: Text(current.kind == .application ? "*.example.com, host.example.com" : "10.0.0.0/24, 10.0.0.5-20, *.example.com"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .font(.egMono)
                    .autocorrectionDisabled()
                    .onSubmit { add(draft) }
                if let kind = HostGroup.kind(of: draft) { TagLabel(kind.rawValue) }
                Button("Add", systemImage: "plus") { add(draft) }
                    .disabled(draft.trimmingCharacters(in: .whitespaces).isEmpty)
                Button("Paste", systemImage: "doc.on.clipboard") { add(NSPasteboard.general.string(forType: .string) ?? "") }
                    .help("Add every entry on the clipboard")
            }
            if !rejected.isEmpty {
                Text("Not added: \(rejected.prefix(3).joined(separator: ", "))\(rejected.count > 3 ? " and \(rejected.count - 3) more" : "")")
                    .font(.caption).foregroundStyle(Theme.attention)
            }

            Table(entries, selection: $selection) {
                TableColumn("Type") { entry in
                    Label(entry.kind?.rawValue ?? "Unknown", systemImage: symbol(entry.kind))
                }
                .width(min: 90, ideal: 100, max: 120)
                TableColumn("Entry") { entry in
                    EntryField(value: entry.id) { replace(entry.id, with: $0) }
                }
                TableColumn("Covers") { entry in
                    Text(covers(entry.id)).foregroundStyle(.secondary)
                }
                .width(min: 90, ideal: 120, max: 160)
            }
            .contextMenu(forSelectionType: String.self) { ids in
                if !ids.isEmpty {
                    Button("Copy", systemImage: "doc.on.doc") { copy(ids) }
                    Button("Remove", systemImage: "minus.circle", role: .destructive) { remove(ids) }
                }
            }
            .onDeleteCommand { remove(selection) }
            .overlay {
                if current.entries.isEmpty {
                    EmptyState("No Entries", systemImage: "server.rack", message: "")
                }
            }

            HStack(spacing: Theme.Spacing.s) {
                Button("Remove", systemImage: "minus") { remove(selection) }.disabled(selection.isEmpty)
                Spacer()
                TextField("Search entries", text: $search, prompt: Text("Search"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 180)
            }
        }
        .padding(Theme.Spacing.l)
    }

    private func symbol(_ kind: HostGroup.EntryKind?) -> String {
        switch kind {
        case .address: "number"
        case .subnet: "square.grid.3x3"
        case .range: "arrow.left.and.right"
        case .name: "globe"
        case .domain: "globe.badge.chevron.backward"
        case nil: "questionmark"
        }
    }

    private func covers(_ entry: String) -> String {
        if let count = HostGroup.addressCount(of: entry) {
            return count == 1 ? "1 address" : count < 1e9 ? "\(Int(count).formatted()) addresses" : "Over a billion"
        }
        return HostGroup.kind(of: entry) == .domain ? "With subdomains" : "This name only"
    }

    private func commitPorts() {
        let parts = portsText.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isNewline }).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        portsRejected = parts.filter { !PortGroup.isValid($0) }
        guard var g = model.hostGroups.first(where: { $0.id == group.id }) else { return }
        g.ports = parts.filter(PortGroup.isValid)
        model.updateHostGroup(g)
        if let stored = model.hostGroups.first(where: { $0.id == group.id }) {
            portsText = (stored.ports + portsRejected).joined(separator: ", ")
        }
    }

    private func commitName() {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var g = model.hostGroups.first(where: { $0.id == group.id }) else { return }
        if trimmed.isEmpty { name = g.name; return }
        g.name = trimmed
        model.updateHostGroup(g)
    }

    private func change(_ transform: ([String]) -> [String]) {
        guard var g = model.hostGroups.first(where: { $0.id == group.id }) else { return }
        g.entries = transform(g.entries)
        model.updateHostGroup(g)
    }

    private func add(_ text: String) {
        let parts = text.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == ";" || $0.isWhitespace }).map(String.init)
        let valid = parts.filter(HostGroup.isValid)
        rejected = parts.filter { !HostGroup.isValid($0) }
        change { $0 + valid }
        draft = text == draft ? rejected.joined(separator: " ") : draft
    }

    private func replace(_ old: String, with new: String) -> Bool {
        guard HostGroup.isValid(new) else {
            rejected = [new]
            return false
        }
        rejected = []
        change { $0.map { $0 == old ? new : $0 } }
        return true
    }

    private func remove(_ ids: Set<String>) {
        change { $0.filter { !ids.contains($0) } }
        selection.subtract(ids)
    }

    private func copy(_ ids: Set<String>) {
        let lines = (model.hostGroups.first { $0.id == group.id }?.entries ?? []).filter(ids.contains)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }
}

struct EntryField: View {
    let value: String
    let commit: (String) -> Bool
    @State private var text = ""
    @FocusState private var focused: Bool

    var body: some View {
        TextField("Entry", text: $text)
            .labelsHidden()
            .textFieldStyle(.plain)
            .font(.egMono)
            .autocorrectionDisabled()
            .focused($focused)
            .onAppear { text = value }
            .onChange(of: value) { text = value }
            .onSubmit { save() }
            .onChange(of: focused) { if !focused { save() } }
    }

    private func save() {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed != value else { return }
        if !commit(trimmed) { text = value }
    }
}
