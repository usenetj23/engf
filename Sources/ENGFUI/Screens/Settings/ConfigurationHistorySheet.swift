import SwiftUI
import ENGFCore

struct ConfigurationHistorySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var headers: [ConfigurationSnapshot.Header] = []
    @State private var selectedID: UUID?
    @State private var name = ""
    @State private var loaded: ConfigurationSnapshot?
    @State private var diff: ConfigurationDiff?
    @State private var confirmRestore = false
    @State private var failure: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField("Name", text: $name, prompt: Text("Snapshot name"))
                    .textFieldStyle(.roundedBorder).onSubmit(save)
                Button("Save Snapshot", action: save)
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
                    .help("Keep the rules, groups, profiles, lists and settings as they are now. At most \(ConfigurationSnapshots.limit) snapshots are kept; the oldest is removed first.")
            }
            .padding(Theme.Spacing.m)
            Divider()
            HStack(spacing: 0) {
                snapshotList.frame(width: 240)
                Divider()
                detail.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            Divider()
            HStack {
                if let failure { Text(failure).foregroundStyle(Theme.attention).lineLimit(2) }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .frame(width: 780, height: 520)
        .task { reload() }
        .task(id: selectedID) { await loadSelected() }
        .confirmationDialog("Restore this snapshot?", isPresented: $confirmRestore, titleVisibility: .visible, presenting: loaded) { snapshot in
            Button("Restore and Restart eNGF", role: .destructive) { restoreAll(snapshot) }
            Button("Cancel", role: .cancel) {}
        } message: { snapshot in
            Text("Your rules, profiles, blocklists and settings are replaced by those of “\(snapshot.name)”. History, keys, services, permissions and the filter mode of this Mac stay. A snapshot of what you have now is saved first.")
        }
    }

    private var snapshotList: some View {
        List(headers, selection: $selectedID) { header in
            VStack(alignment: .leading, spacing: 2) {
                Text(header.name).lineLimit(1)
                Text(header.createdAt.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
            }
            .tag(header.id)
        }
        .overlay { if headers.isEmpty { EmptyState("No Snapshots", systemImage: "clock.arrow.circlepath", message: "") } }
        .help("Snapshots of your setup, newest first. One is saved by hand or automatically before a restore or an import.")
    }

    @ViewBuilder private var detail: some View {
        if let loaded, let diff {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                HStack {
                    Text(loaded.name).font(.title3.weight(.semibold)).lineLimit(1)
                    Spacer()
                    Button("Restore Snapshot…") { confirmRestore = true }
                        .help("Replace your whole setup with this snapshot and restart eNGF. A snapshot of what you have now is saved first.")
                    Button("Delete", role: .destructive) { delete(loaded.id) }
                        .help("Delete this snapshot")
                }
                if diff.isEmpty {
                    ContentUnavailableView("Same as now", systemImage: "equal.circle")
                } else {
                    List {
                        ForEach(diff.sections) { section in
                            Section(section.title) {
                                ForEach(section.changes) { change in row(change, section: section, snapshot: loaded) }
                            }
                        }
                    }
                    .help("What a restore would do to the setup you have now, by name")
                }
            }
            .padding(Theme.Spacing.m)
        } else {
            ContentUnavailableView("No Snapshot Selected", systemImage: "clock.arrow.circlepath")
        }
    }

    private func row(_ change: ConfigurationDiff.Change, section: ConfigurationDiff.Section, snapshot: ConfigurationSnapshot) -> some View {
        HStack {
            TagLabel(Self.verb(change.kind), tone: change.kind == .removed ? .warning : .neutral)
            Text(change.name).lineLimit(1)
            Spacer()
            if section.title == "Rules", change.kind != .added {
                Button("Restore Rule") { restoreRule(change.id, from: snapshot) }
                    .help("Put only this rule back as the snapshot has it. Nothing else changes.")
            }
        }
    }

    private static func verb(_ kind: ConfigurationDiff.Kind) -> String {
        switch kind { case .added: "Restore adds"; case .removed: "Restore removes"; case .changed: "Restore changes" }
    }


    private func reload() {
        guard let library = model.snapshotLibrary else { return }
        Task {
            headers = await Task.detached { library.list() }.value
            if selectedID == nil { selectedID = headers.first?.id }
        }
    }

    private func loadSelected() async {
        loaded = nil; diff = nil
        guard let id = selectedID, let library = model.snapshotLibrary else { return }
        do {
            let snapshot = try await Task.detached { try library.load(id) }.value
            let current = try await model.currentSetup()
            loaded = snapshot
            diff = await Task.detached { ConfigurationDiff.between(current, snapshot.backup) }.value
        } catch {
            failure = "Couldn’t read the snapshot. \(error.localizedDescription)"
        }
    }

    private func save() {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                try await model.saveSnapshot(name: trimmed)
                name = ""; failure = nil
                selectedID = nil
                reload()
            } catch { failure = "Couldn’t save the snapshot. \(error.localizedDescription)" }
        }
    }

    private func delete(_ id: UUID) {
        model.snapshotLibrary?.delete(id)
        selectedID = nil
        reload()
    }

    private func restoreRule(_ id: UUID, from snapshot: ConfigurationSnapshot) {
        if model.restoreRule(id, from: snapshot.backup) { failure = nil } else { failure = "Couldn’t put the rule back." }
        Task { await loadSelected() }
    }

    private func restoreAll(_ snapshot: ConfigurationSnapshot) {
        Task {
            do {
                try await model.restoreBackup(snapshot.backup)
                guard model.persistenceClosed else { return }
                try Relaunch.now()
            } catch {
                failure = model.persistenceClosed ? "It is restored. Quit eNGF and open it again." : "Nothing was changed. \(error.localizedDescription)"
            }
        }
    }
}
