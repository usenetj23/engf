import SwiftUI
import AppKit
import ENGFCore

struct HostsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Selection? = .system
    @State private var pendingDelete: HostsProfile?
    @State private var showsAccess = false

    enum Selection: Hashable { case system, profile(UUID) }

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 260)
            Divider()
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(Route.hosts.title)
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItemGroup {
                if model.hostsOriginal != nil {
                    Button(tr("Restore Original"), systemImage: "arrow.uturn.backward") { Task { await model.applyHosts(restoringOriginal: true) } }
                        .disabled(model.hostsApplying)
                        .help(tr("Write back the hosts file eNGF found before its first change"))
                }
                Button(tr("Flush DNS"), systemImage: "arrow.triangle.2.circlepath") { Task { await model.flushDNS() } }
                    .help(tr("Empty the DNS caches of this Mac"))
                Button(tr("Access"), systemImage: "lock.open") { showsAccess = true }
                    .help(tr("Write the hosts file without a password, and guard it against other programs"))
                Button(tr("Apply"), systemImage: "checkmark.circle") { Task { await model.applyHosts() } }
                    .disabled(model.activeHostsProfile == nil || model.hostsApplying || model.hostsAreApplied)
                    .help(tr("Write the profile that is on to /etc/hosts"))
            }
        }
        .sheet(isPresented: $showsAccess) { HostsAccessSheet() }
        .confirmationDialog(pendingDelete.map { tr("Delete “\($0.name)”?") } ?? "",
                            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { profile in
            Button(tr("Delete Profile"), role: .destructive) {
                model.deleteHostsProfile(profile.id)
                selection = .system
            }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { _ in Text(tr("This can’t be undone.")) }
    }

    private var subtitle: String {
        guard let active = model.activeHostsProfile else { return tr("No profile is on") }
        return model.hostsAreApplied ? tr("“\(active.name)” is applied") : tr("“\(active.name)” is on, not applied yet")
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(selection: $selection) {
                Label(tr("System Hosts"), systemImage: "doc.text").tag(Selection.system)
                Section(tr("Profiles")) {
                    ForEach(model.hostsProfiles) { profile in
                        HStack {
                            Text(profile.name).lineLimit(1)
                            Spacer()
                            Toggle(tr("On"), isOn: Binding(get: { profile.isEnabled }, set: { on in Task { await model.switchHostsProfile(profile.id, on) } }))
                                .labelsHidden().toggleStyle(.switch).controlSize(.small)
                        }
                        .tag(Selection.profile(profile.id))
                    }
                }
            }
            Divider()
            HStack(spacing: Theme.Spacing.xs) {
                Menu {
                    Button(tr("New Profile"), systemImage: "plus") { newProfile() }
                    Button(tr("New from System Hosts"), systemImage: "doc.on.doc") { newProfile(content: model.systemHostsText()) }
                    Button(tr("Import from HostSwitch…"), systemImage: "square.and.arrow.down") { importHostSwitch() }
                } label: { Image(systemName: "plus") }
                    .menuStyle(.borderlessButton).fixedSize()
                    .help(tr("New Profile")).accessibilityLabel(tr("New profile"))
                Button { if case .profile(let id) = selection { pendingDelete = model.hostsProfiles.first { $0.id == id } } } label: { Image(systemName: "minus") }
                    .help(tr("Delete Profile")).accessibilityLabel(tr("Delete selected profile"))
                    .disabled({ if case .profile = selection { false } else { true } }())
                Spacer()
            }
            .buttonStyle(.borderless)
            .padding(Theme.Spacing.s)
        }
    }

    @ViewBuilder private var detail: some View {
        switch selection {
        case .profile(let id):
            if let profile = model.hostsProfiles.first(where: { $0.id == id }) {
                HostsEditor(profile: profile).id(profile.id)
            } else {
                EmptyState(tr("No Profile Selected"), systemImage: "doc.text", message: "")
            }
        default:
            SystemHostsView().id(model.hostsRevision)
        }
    }

    private func newProfile(content: String = "") {
        let names = Set(model.hostsProfiles.map(\.name))
        var name = tr("New Profile"), n = 2
        while names.contains(name) { name = tr("New Profile \(n)"); n += 1 }
        if let profile = model.addHostsProfile(name: name, content: content) { selection = .profile(profile.id) }
    }

    private func importHostSwitch() {
        let panel = NSOpenPanel()
        panel.title = tr("Import from HostSwitch")
        panel.message = tr("Choose the profiles.json of HostSwitch.")
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: NSHomeDirectory() + "/Library/Application Support/dev.hostswitch.app")
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        model.importHostSwitch(from: url)
    }
}

private struct SystemHostsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HostsTextView(text: .constant(model.systemHostsText()), isEditable: false)
    }
}

private struct HostsEditor: View {
    @Environment(AppModel.self) private var model
    let profile: HostsProfile
    @State private var name: String
    @State private var text: String
    @FocusState private var nameFocused: Bool

    init(profile: HostsProfile) {
        self.profile = profile
        _name = State(initialValue: profile.name)
        _text = State(initialValue: profile.content)
    }

    private var stored: HostsProfile { model.hostsProfiles.first { $0.id == profile.id } ?? profile }
    private var report: HostsFile.Report { HostsFile.analyze(text) }
    private var isChanged: Bool { text != stored.content }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField(tr("Name"), text: $name).textFieldStyle(.roundedBorder).font(.title3.weight(.semibold))
                    .focused($nameFocused).onSubmit(commitName)
                Button(tr("Save"), systemImage: "square.and.arrow.down") { save() }
                    .keyboardShortcut("s", modifiers: .command)
                    .disabled(!isChanged || !report.isWritable)
            }
            .padding(Theme.Spacing.m)
            findings
            HostsTextView(text: $text)
        }
        .onChange(of: nameFocused) { if !nameFocused { commitName() } }
        .onDisappear { commitName() }
    }

    @ViewBuilder private var findings: some View {
        let report = report
        if !report.mixedPublic.isEmpty || !report.problems.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if !report.mixedPublic.isEmpty {
                    Label(tr("Private and public addresses are mixed: \(report.mixedPublic.prefix(4).joined(separator: ", "))"),
                          systemImage: "exclamationmark.triangle")
                }
                ForEach(Array(report.problems.prefix(4)), id: \.self) { problem in
                    Text(problem.line == 0 ? problem.text : tr("Line \(problem.line): \(problem.text)"))
                }
                if report.problems.count > 4 { Text(tr("and \(report.problems.count - 4) more")) }
            }
            .font(.callout).foregroundStyle(Theme.attention)
            .frame(maxWidth: .infinity, alignment: .leading).padding(Theme.Spacing.m)
            .background(Theme.attention.opacity(0.12))
        }
    }

    private func save() {
        var updated = stored
        updated.content = text
        model.updateHostsProfile(updated)
    }

    private func commitName() {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { name = stored.name; return }
        var updated = stored
        updated.name = trimmed
        model.updateHostsProfile(updated)
    }
}

private struct HostsAccessSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var confirmsGrant = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(tr("Hosts File Access")).font(.title2.weight(.semibold))
            Form {
                LabeledContent(tr("Write without a password")) {
                    if model.hostsCanWrite {
                        HStack {
                            Text(tr("Granted")).foregroundStyle(Theme.allowed)
                            Button(tr("Revoke")) { Task { await model.revokeHostsAccess() } }
                        }
                    } else {
                        Button(tr("Grant…")) { confirmsGrant = true }
                    }
                }
                Toggle(tr("Restore the profile that is on when another program changes the file"), isOn: model.setting(\.hostsGuardEnabled))
                    .disabled(!model.hostsCanWrite)
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: Theme.Sheet.medium)
        .onAppear { model.refreshHostsAccess() }
        .confirmationDialog(tr("Let this account write the hosts file?"), isPresented: $confirmsGrant, titleVisibility: .visible) {
            Button(tr("Grant Access")) { Task { await model.grantHostsAccess() } }
            Button(tr("Cancel"), role: .cancel) {}
        } message: {
            Text(AppModel.hostsGrantWarning)
        }
    }
}
