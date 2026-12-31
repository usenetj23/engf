import SwiftUI
import ENGFCore

struct ManagedNotice: View {
    var body: some View {
        Label(AppModel.managedTitle, systemImage: "building.2")
            .foregroundStyle(.secondary)
    }
}

struct ManagedSection: View {
    @Environment(AppModel.self) private var model
    @State private var isExporting = false

    var body: some View {
        Section(tr("Managed Settings")) {
            if let refusal = model.managedRefusal {
                LabeledContent(tr("Profile refused")) { Text(shown(refusal)).foregroundStyle(Theme.attention).multilineTextAlignment(.trailing) }
            }
            if let managed = model.managedSettings {
                ManagedNotice()
                LabeledContent(tr("Mode")) { Text(managed.mode?.title ?? tr("Not set")) }
                LabeledContent(tr("Managed rules")) { Text(tr("\(managed.rules.count)")) }
                LabeledContent(tr("Settings lock")) { Text(managed.locksSettings ? tr("On, an administrator unlocks") : tr("Not set")) }
                LabeledContent(tr("Uninstall##row")) { Text(managed.disablesUninstall ? tr("Disabled") : tr("Not set")) }
            }
            LabeledContent(tr("Managed profile")) {
                Button(tr("Export…")) { isExporting = true }
                    .help(tr("Save chosen settings and rules as a configuration profile for the whole Mac, for an MDM server or to install by hand"))
            }
        }
        .settingsAnchor("Managed Settings")
        .sheet(isPresented: $isExporting) { ManagedExportSheet() }
    }
}

private struct ManagedExportSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var mode: OperatingMode?
    @State private var locksSettings = false
    @State private var disablesUninstall = false
    @State private var groupIDs: Set<UUID> = []
    @State private var report: String?

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section(tr("Settings")) {
                    Picker(tr("Mode"), selection: $mode) {
                        Text(tr("Not set")).tag(OperatingMode?.none)
                        ForEach(OperatingMode.allCases) { Text($0.title).tag(OperatingMode?.some($0)) }
                    }
                    Toggle(tr("Lock settings for an administrator"), isOn: $locksSettings)
                    Toggle(tr("Disable uninstall"), isOn: $disablesUninstall)
                }
                Section(tr("Rules of These Groups")) {
                    ForEach(model.groups) { group in
                        Toggle(group.title, isOn: Binding(get: { groupIDs.contains(group.id) },
                                                         set: { on in if on { groupIDs.insert(group.id) } else { groupIDs.remove(group.id) } }))
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button(tr("Cancel"), role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(tr("Export…"), action: export)
                    .keyboardShortcut(.defaultAction)
            }
            .padding()
        }
        .frame(width: 460, height: 480)
        .alert(tr("Managed Profile"), isPresented: Binding(get: { report != nil }, set: { if !$0 { report = nil; dismiss() } })) {
            Button(tr("OK")) { report = nil; dismiss() }
        } message: {
            Text(report ?? "")
        }
    }

    private func export() {
        let made = model.managedExport(mode: mode, locksSettings: locksSettings, disablesUninstall: disablesUninstall, groupIDs: groupIDs)
        guard let url = SettingsFilePanels.saveLocation(title: tr("Export Managed Profile"), name: "eNGF Managed.mobileconfig") else { return }
        do {
            try made.settings.profile(domain: FilterIPC.appBundleID).write(to: url, options: .atomic)
            let left = made.leftOut == 0 ? "" : "\n" + tr("\(made.leftOut) rules were left out: a profile cannot carry their conditions.")
            report = tr("Exported \(made.settings.rules.count) rules.") + left
        } catch {
            report = error.localizedDescription
        }
    }
}
