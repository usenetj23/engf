import SwiftUI
import ENGFCore

struct NetworkObjectDraft: Identifiable, Equatable {
    let id = UUID()
    var name: String
    var entry: String

    var kind: HostGroup.Kind? { AppModel.objectKind(of: entry) }
}

struct NetworkObjectRequest: Identifiable {
    let id = UUID()
    var drafts: [NetworkObjectDraft]
}

struct NewNetworkObjectSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var drafts: [NetworkObjectDraft]
    let added: ([HostGroup]) -> Void

    init(request: NetworkObjectRequest, added: @escaping ([HostGroup]) -> Void) {
        _drafts = State(initialValue: request.drafts)
        self.added = added
    }

    var body: some View {
        VStack(spacing: 0) {
            Text(drafts.count == 1 ? tr("New Network Object") : tr("New Network Objects")).font(.title3.weight(.semibold))
                .frame(maxWidth: .infinity, alignment: .leading).padding([.horizontal, .top])
            Form {
                ForEach($drafts) { NetworkObjectDraftSection(draft: $0) }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button(tr("Cancel"), role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Add"), action: add).keyboardShortcut(.defaultAction).disabled(!canAdd)
            }
            .padding([.horizontal, .bottom])
        }
        .sheetFrame(width: Theme.Sheet.medium)
    }

    private var canAdd: Bool { Self.canAdd(drafts, in: model) }

    static func canAdd(_ drafts: [NetworkObjectDraft], in model: AppModel) -> Bool {
        let servers = drafts.map { HostGroup.matchers(for: $0.entry) }
        return !drafts.isEmpty && Set(servers).count == drafts.count && drafts.allSatisfy { draft in
            draft.kind != nil && !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && model.networkObject(for: draft.entry) == nil
        }
    }

    private func add() {
        guard canAdd else { return }
        let objects = drafts.compactMap { model.addNetworkObject($0.entry, name: $0.name) }
        dismiss()
        added(objects)
    }
}

private struct NetworkObjectDraftSection: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: NetworkObjectDraft
    @State private var foundNames: [AppModel.DeviceName]?

    var body: some View {
        Section {
            HStack {
                TextField(tr("Name"), text: $draft.name)
                DeviceNameButton(address: draft.entry.trimmingCharacters(in: .whitespacesAndNewlines), names: $foundNames)
            }
            DeviceNameRows(names: $foundNames) { draft.name = $0 }
            TextField(tr("Address or name"), text: $draft.entry, prompt: Text(tr("203.0.113.5, 10.0.0.0/24 or example.com"))).font(.egMono).autocorrectionDisabled()
            LabeledContent(tr("Type"), value: draft.kind?.title ?? tr("Not valid"))
            if let object = model.networkObject(for: draft.entry) {
                Text(tr("Already in Network Objects as “\(object.name)”")).foregroundStyle(Theme.attention)
            }
        }
        .onChange(of: draft.entry) { foundNames = nil }
    }
}

extension View {
    func networkObjectSheet(_ request: Binding<NetworkObjectRequest?>, added: @escaping ([HostGroup]) -> Void = { _ in }) -> some View {
        sheet(item: request) { NewNetworkObjectSheet(request: $0, added: added) }
    }
}
