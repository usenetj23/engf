import SwiftUI
import ENGFCore

struct ConfigurationHistorySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var headers: [ConfigurationSnapshot.Header] = []
    @State private var selectedID: UUID?
    @State private var name = ""
    @State private var loaded: ConfigurationSnapshot?
    @State private var restorable: SettingsBackup?
    @State private var diff: ConfigurationDiff?
    @State private var confirmRestore = false
    @State private var failure: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField(tr("Name"), text: $name, prompt: Text(tr("Snapshot name")))
                    .textFieldStyle(.roundedBorder).onSubmit(save)
                Button(tr("Save Snapshot"), action: save)
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
                    .help(tr("Keep the rules, groups, profiles, lists and settings as they are now. At most \(ConfigurationSnapshots.limit) snapshots are kept; the oldest is removed first."))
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
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .listSheetFrame(width: Theme.Sheet.extraWide, idealHeight: 520)
        .task { reload() }
        .task(id: selectedID) { await loadSelected() }
        .confirmationDialog(loaded?.source == nil ? tr("Restore this snapshot?") : tr("Roll back to this version?"), isPresented: $confirmRestore,
                            titleVisibility: .visible, presenting: restorable) { backup in
            Button(loaded?.source == nil ? tr("Restore and Restart eNGF") : tr("Roll Back and Restart eNGF"), role: .destructive) { restoreAll(backup) }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { _ in
            Text(tr("Your rules, profiles, blocklists and settings are replaced by those of “\(loaded.map { Self.title($0.header) } ?? "")”. History, keys, services, permissions and the filter mode of this Mac stay. A snapshot of what you have now is saved first."))
        }
    }

    private var snapshotList: some View {
        List(headers, selection: $selectedID) { header in
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                HStack(spacing: Theme.Spacing.s) {
                    Text(Self.title(header)).lineLimit(1)
                    if header.isAutomatic { TagLabel(tr("Automatic"), tone: .neutral) }
                }
                Text(header.createdAt.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
            }
            .help(shown(header.note ?? ""))
            .tag(header.id)
        }
        .overlay { if headers.isEmpty { EmptyState(tr("No Snapshots"), systemImage: "clock.arrow.circlepath", message: "") } }
        .help(tr("Snapshots and versions of your setup, newest first. A snapshot is saved by hand or before a restore or an import. A version is saved by itself a few seconds after changes, and when eNGF quits."))
    }

    @ViewBuilder private var detail: some View {
        if let loaded, let diff {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                HStack {
                    Text(Self.title(loaded.header)).font(.title3.weight(.semibold)).lineLimit(1)
                        .help(shown(loaded.note ?? ""))
                    Spacer()
                    if loaded.source == nil {
                        Button(tr("Restore Snapshot…")) { confirmRestore = true }
                            .help(tr("Replace your whole setup with this snapshot and restart eNGF. A snapshot of what you have now is saved first."))
                        Button(tr("Delete"), role: .destructive) { delete(loaded.id) }
                            .help(tr("Delete this snapshot"))
                    } else {
                        Button(tr("Roll Back…")) { confirmRestore = true }
                            .help(tr("Replace your whole setup with this version and restart eNGF. A snapshot of what you have now is saved first."))
                    }
                }
                if diff.isEmpty {
                    ContentUnavailableView(tr("Same as now"), systemImage: "equal.circle")
                } else {
                    List {
                        ForEach(diff.sections) { section in
                            Section(shown(section.title)) {
                                ForEach(section.changes) { change in row(change) }
                            }
                        }
                    }
                    .help(tr("What a restore would do to the setup you have now, by name"))
                }
            }
            .padding(Theme.Spacing.m)
        } else {
            ContentUnavailableView(tr("No Snapshot Selected"), systemImage: "clock.arrow.circlepath")
        }
    }

    private func row(_ change: ConfigurationDiff.Change) -> some View {
        HStack {
            TagLabel(Self.verb(change.kind), tone: change.kind == .removed ? .warning : .neutral)
            Text(change.name).lineLimit(1)
            Spacer()
            if isRule(change.id), change.kind != .removed {
                Button(tr("Restore Rule")) { restoreRule(change.id) }
                    .help(tr("Put only this rule back as the snapshot has it. Nothing else changes."))
            }
        }
    }

    private func isRule(_ id: UUID) -> Bool {
        model.rules.contains { $0.id == id } || restorable?.rules.contains { $0.id == id } == true
    }

    private static func verb(_ kind: ConfigurationDiff.Kind) -> String {
        switch kind { case .added: tr("Restore adds"); case .removed: tr("Restore removes"); case .changed: tr("Restore changes") }
    }

    static func title(_ header: ConfigurationSnapshot.Header) -> String {
        header.source.map { tr("Version: \(ConfigurationSource.titles($0))") } ?? shown(header.name)
    }


    private func reload() {
        let libraries = [model.snapshotLibrary, model.versionLibrary].compactMap { $0 }
        Task {
            headers = await Task.detached { libraries.flatMap { $0.list() }.sorted { $0.createdAt > $1.createdAt } }.value
            if selectedID == nil { selectedID = headers.first?.id }
        }
    }

    private func loadSelected() async {
        loaded = nil; diff = nil; restorable = nil
        guard let id = selectedID, let header = headers.first(where: { $0.id == id }),
              let library = header.isAutomatic ? model.versionLibrary : model.snapshotLibrary else { return }
        do {
            let snapshot = try await Task.detached { try library.load(id) }.value
            let current = try await model.currentSetup()
            let backup = ConfigurationVersions.filled(snapshot, from: current)
            loaded = snapshot
            restorable = backup
            diff = await Task.detached { ConfigurationDiff.between(current, backup) }.value
        } catch {
            failure = tr("Couldn’t read the snapshot. \(error.localizedDescription)")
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
            } catch { failure = tr("Couldn’t save the snapshot. \(error.localizedDescription)") }
        }
    }

    private func delete(_ id: UUID) {
        model.snapshotLibrary?.delete(id)
        selectedID = nil
        reload()
    }

    private func restoreRule(_ id: UUID) {
        guard let restorable else { return }
        if model.restoreRule(id, from: restorable) { failure = nil } else { failure = tr("Couldn’t put the rule back.") }
        Task { await loadSelected() }
    }

    private func restoreAll(_ backup: SettingsBackup) {
        Task {
            do {
                try await model.restoreBackup(backup)
                guard model.isRestored else { return }
                try Relaunch.now()
            } catch {
                failure = model.isRestored ? tr("It is restored. Quit eNGF and open it again.") : tr("Nothing was changed. \(error.localizedDescription)")
            }
        }
    }
}
