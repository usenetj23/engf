import SwiftUI
import ENGFCore

struct TripwireSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Toggle(tr("Place canary files"), isOn: setting(\.tripwireCanariesEnabled))
                .infoHelp(tr("Write decoy files into your folders and raise a finding when one is tampered with. It writes files into the folders chosen below. Off by default."), more: tr("eNGF places decoy files in your folders and raises a finding when one is changed or removed, which can point to ransomware. It writes files into the folders chosen below. Off by default."))
            if model.settings.tripwireCanariesEnabled {
                Picker(tr("Folders"), selection: setting(\.tripwireCanaryLocation)) {
                    ForEach(AppSettings.CanaryLocation.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                    .infoHelp(tr("Where the canary files go, inside your home folder."), more: tr("Chooses which folders inside your home folder receive canary files."))
                LabeledContent(tr("Files")) {
                    Text(canaryFilesText)
                        .font(.caption).foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                        .textSelection(.enabled)
                }
                .help(tr("The canary files currently in place, inside your home folder. A finding is raised when one is changed or removed."))
                Button(tr("Reset Canaries")) { model.resetCanaries() }
                    .help(tr("Replace every canary with a fresh one, after you checked a tampering finding"))
                if model.features.captureAccess {
                    Toggle(tr("Watch who changes the canary files"), isOn: setting(\.canaryWatchEnabled))
                        .infoHelp(tr("Name the program that changes, renames or deletes a canary file, at the moment it does. Uses eNGF's Endpoint Security extension; nothing is blocked."), more: tr("Without this, eNGF checks the canary files about once a minute and cannot say who changed one. With it, eNGF's Endpoint Security extension is told of every write, rename and deletion of exactly these files, and the finding names the program right away. It sees no other file and never reads the canaries' contents. It keeps watching while eNGF is closed. macOS asks you to allow the extension, and the extension needs Full Disk Access."))
                    if model.settings.canaryWatchEnabled { EndpointStatusRows(capability: \.canaries) }
                }
            }
            Toggle(tr("Listen on a decoy port"), isOn: setting(\.honeyPortEnabled))
                .infoHelp(tr("Open a decoy UDP port on 127.0.0.1 and raise a finding when something reaches it. Off by default."), more: tr("eNGF listens on a decoy UDP port on 127.0.0.1, the loopback address of this Mac, and raises a finding when something reaches it. Nothing legitimate should use it. Off by default."))
            if model.settings.honeyPortEnabled {
                LabeledContent(tr("Listening")) {
                    if let port = model.honeyPortListening {
                        Text(tr("UDP 127.0.0.1:\(String(port))")).font(.caption.monospaced())
                    } else {
                        Text(tr("Not running")).foregroundStyle(Theme.attention)
                    }
                }
                .help(tr("The loopback address and UDP port of the decoy. A finding is raised when something reaches it. Not running means the port could not be opened."))
            }
            Toggle(tr("Detect ARP spoofing and Wi-Fi twins"), isOn: setting(\.spoofDetectionEnabled))
                .infoHelp(tr("Look for ARP spoofing and Wi-Fi twin networks in tables and Wi-Fi state macOS already has. It is read-only and sends nothing on the network."), more: tr("eNGF reads the ARP tables and Wi-Fi state that macOS already keeps and looks for signs of ARP spoofing and of a Wi-Fi network that imitates another. It is read-only and sends nothing on the network."))
            Toggle(tr("Update the list of DNS over HTTPS services"), isOn: setting(\.updatesDoHList))
                .infoHelp(tr("Add HaGeZi's encrypted DNS list to the built-in DNS over HTTPS services. It downloads the list from cdn.jsdelivr.net about every 8 hours. Off by default."), more: tr("Extends the built-in list of DNS over HTTPS services with HaGeZi's list, so that more encrypted DNS services are recognized. This connects to cdn.jsdelivr.net about every 8 hours while it is on. Off by default."))
            if model.settings.updatesDoHList {
                LabeledContent(tr("DNS over HTTPS list")) {
                    Text(dohListText).foregroundStyle(model.dohList?.lastError == nil ? Color.secondary : Theme.attention)
                }
                .help(tr("The downloaded list of encrypted DNS services, with the number of domains and when it was updated. It comes from cdn.jsdelivr.net and is refreshed about every 8 hours while the setting is on."))
            }
        } header: {
            Text(tr("Tripwire"))
        }
        .settingsAnchor("Tripwire")
    }

    private var dohListText: String {
        guard let list = model.dohList else { return tr("Downloading") }
        if let error = list.lastError { return list.domains.isEmpty ? shown(error) : tr("\(list.domains.count) domains, update failed") }
        return tr("\(list.domains.count) domains, \(list.updatedAt.formatted(date: .abbreviated, time: .shortened))")
    }

    private var canaryFilesText: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let paths = model.canaryPaths.map { $0.hasPrefix(home) ? "~" + $0.dropFirst(home.count) : $0 }
        return paths.isEmpty ? tr("None yet") : paths.joined(separator: "\n")
    }

    private func setting<V>(_ keyPath: WritableKeyPath<AppSettings, V>) -> Binding<V> {
        Binding(get: { model.settings[keyPath: keyPath] },
                set: { value in model.updateSettingsFromWindow { $0[keyPath: keyPath] = value } })
    }
}
