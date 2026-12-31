import SwiftUI
import AppKit
import ENGFCore

struct PortGroupDetail: View {
    @Environment(AppModel.self) private var model
    let group: PortGroup
    @State private var name: String
    @State private var draft = ""
    @State private var search = ""
    @State private var selection: Set<String> = []
    @State private var rejected: [String] = []
    @State private var showsCatalog = false
    @FocusState private var nameFocused: Bool

    private struct Entry: Identifiable {
        let id: String
        var kind: PortGroup.EntryKind? { PortGroup.kind(of: id) }
    }

    init(group: PortGroup) {
        self.group = group
        _name = State(initialValue: group.name)
    }

    var body: some View {
        let current = model.portGroups.first { $0.id == group.id } ?? group
        let entries = current.entries.filter { search.isEmpty || $0.localizedCaseInsensitiveContains(search) }.map { Entry(id: $0) }

        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            TextField(tr("Group name"), text: $name)
                .textFieldStyle(.roundedBorder)
                .font(.title3.weight(.semibold))
                .focused($nameFocused)
                .onSubmit { commitName() }
                .onChange(of: nameFocused) { if !nameFocused { commitName() } }
                .onDisappear { commitName() }
            MachineScopeToggle(machineID: current.machineID) { id in var g = current; g.machineID = id; model.updatePortGroup(g) }

            HStack(spacing: Theme.Spacing.s) {
                TextField(tr("New entry"), text: $draft, prompt: Text(tr("443, 8000-8100, tcp:53, https")))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .font(.egMono)
                    .autocorrectionDisabled()
                    .onSubmit { add(draft) }
                if let kind = PortGroup.kind(of: draft) { TagLabel(kind.title) }
                Button(tr("Add"), systemImage: "plus") { add(draft) }
                    .disabled(draft.trimmingCharacters(in: .whitespaces).isEmpty)
                Button(tr("Catalog"), systemImage: "books.vertical") { showsCatalog = true }
                    .popover(isPresented: $showsCatalog) { PortCatalogPicker { add($0) } }
                Button(tr("Paste"), systemImage: "doc.on.clipboard") { add(NSPasteboard.general.string(forType: .string) ?? "") }
                    .help(tr("Add every entry on the clipboard"))
            }
            if !rejected.isEmpty {
                let listed = rejected.prefix(3).joined(separator: ", ")
                Text(rejected.count > 3 ? tr("Not added: \(listed) and \(rejected.count - 3) more") : tr("Not added: \(listed)"))
                    .font(.caption).foregroundStyle(Theme.attention)
            }

            ListTable(entries, name: "objectEntries", label: tr("Entries"), columns: [
                OutlineColumn(id: "type", title: tr("Type"), ideal: 100, min: 90, order: nil) {
                    CellContent(parts: [.symbol(symbol($0.kind), color: .secondaryLabelColor), .text($0.kind?.title ?? tr("Unknown"))])
                },
                OutlineColumn(id: "entry", title: tr("Entry"), ideal: 240, min: 120, order: nil) { .text($0.id, font: .monospaced, help: $0.id) },
                OutlineColumn(id: "covers", title: tr("Ports"), ideal: 180, min: 120, order: nil) { .text(covers($0.id), color: .secondaryLabelColor, help: covers($0.id)) },
            ], fill: "entry", selection: $selection, allowsMultipleSelection: true, edit: OutlineEdit(column: "entry", text: \.id, commit: { replace($0.id, with: $1) }),
                      delete: { remove(selection) }) { ids in
                Button(tr("Copy"), systemImage: "doc.on.doc") { copy(ids) }
                Button(tr("Remove"), systemImage: "minus.circle", role: .destructive) { remove(ids) }
            }
            .overlay {
                if current.entries.isEmpty {
                    EmptyState(tr("No Entries"), systemImage: "rectangle.connected.to.line.below", message: "")
                }
            }

            HStack(spacing: Theme.Spacing.s) {
                Button(tr("Remove"), systemImage: "minus") { remove(selection) }.disabled(selection.isEmpty)
                Spacer()
                TextField(tr("Search entries"), text: $search, prompt: Text(tr("Search")))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 180)
            }
        }
        .padding(Theme.Spacing.l)
    }

    private func symbol(_ kind: PortGroup.EntryKind?) -> String {
        switch kind {
        case .port: "number"
        case .range: "arrow.left.and.right"
        case .service: "app.connected.to.app.below.fill"
        case nil: "questionmark"
        }
    }

    private func covers(_ entry: String) -> String {
        let items = PortGroup.items(for: entry)
        let text = items.prefix(4).map { item -> String in
            let ports = item.low == item.high ? "\(item.low)" : tr("\(String(item.low)) to \(String(item.high))")
            return item.transport == .any ? ports : "\(ports) \(item.transport.title)"
        }.joined(separator: ", ")
        return items.count > 4 ? tr("\(text) and \(items.count - 4) more") : text
    }

    private func commitName() {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var g = model.portGroups.first(where: { $0.id == group.id }) else { return }
        if trimmed.isEmpty { name = g.name; return }
        g.name = trimmed
        model.updatePortGroup(g)
    }

    private func change(_ transform: ([String]) -> [String]) {
        guard var g = model.portGroups.first(where: { $0.id == group.id }) else { return }
        g.entries = transform(g.entries)
        model.updatePortGroup(g)
    }

    private func add(_ text: String) {
        let parts = text.split(whereSeparator: { $0.isNewline || $0 == "," || $0 == ";" || $0.isWhitespace }).map(String.init)
        let valid = parts.filter(PortGroup.isValid)
        rejected = parts.filter { !PortGroup.isValid($0) }
        change { $0 + valid }
        draft = text == draft ? rejected.joined(separator: " ") : draft
    }

    private func replace(_ old: String, with new: String) -> Bool {
        guard PortGroup.isValid(new) else {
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
        let lines = (model.portGroups.first { $0.id == group.id }?.entries ?? []).filter(ids.contains)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }
}


private struct PortCatalogPicker: View {
    let onPick: (String) -> Void
    @State private var search = ""

    private var matches: [(name: String, ports: [UInt16])] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        return PortServices.catalog.filter { q.isEmpty || $0.name.contains(q) || $0.ports.contains { String($0) == q } }
    }

    var body: some View {
        VStack(spacing: Theme.Spacing.s) {
            TextField(tr("Search services"), text: $search, prompt: Text(tr("Name or port")))
                .labelsHidden().textFieldStyle(.roundedBorder)
            List(matches, id: \.name) { service in
                Button { onPick(service.name) } label: {
                    HStack {
                        Text(service.name)
                        Spacer()
                        Text(service.ports.map(String.init).joined(separator: ", ")).foregroundStyle(.secondary).tabularNumbers().lineLimit(1)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(Theme.Spacing.m)
        .frame(width: 340, height: 360)
    }
}
