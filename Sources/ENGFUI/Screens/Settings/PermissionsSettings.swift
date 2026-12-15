import SwiftUI
import AppKit
import ENGFCore

struct PermissionsSettings: View {
    @Environment(AppModel.self) private var model
    @State private var confirmsHostsGrant = false

    var body: some View {
        Form {
            Section("Network") {
                LabeledContent("Network filter") {
                    Text(model.status.text).foregroundStyle(model.status.isFiltering ? Theme.allowed : Theme.attention)
                        .multilineTextAlignment(.trailing)
                }
                .help("What the filter extension reports right now. Blocking, rules and alerts need it to be filtering. It runs only from the signed build in /Applications.")
                LabeledContent("Network extensions") { settingsButton(.networkExtensions) }
                    .help("Where macOS asks you to approve the eNGF filter extension, in System Settings under Login Items and Extensions. The filter and the DNS proxy need that approval.")
                LabeledContent("Local network") { settingsButton(.localNetwork) }
                    .help("The macOS privacy setting that lets apps reach devices on your network. eNGF’s LAN device discovery (Bonjour browsing) needs it to find devices.")
            }
            .settingsAnchor("Network")
            Section("Notifications") {
                LabeledContent("Banners and sounds") {
                    HStack {
                        state(model.notificationAccess == .allowed ? "Allowed" : model.notificationAccess == .denied ? "Not allowed" : "Not asked",
                              isGood: model.notificationAccess == .allowed)
                        if model.notificationAccess == .notDetermined {
                            Button("Allow…") { Task { await model.requestNotificationAccess() } }
                                .help("Ask macOS for permission to show notifications")
                        } else {
                            settingsButton(.notifications)
                        }
                    }
                }
                .help("Lets eNGF show notifications for connections that wait for your answer, security findings and new devices, each when its own notification setting is on.")
            }
            .settingsAnchor("Notifications")
            Section("Location") {
                LabeledContent("Wi-Fi network names and the map") {
                    HStack {
                        state(model.wifiNameAccess == .authorised ? "Allowed" : model.wifiNameAccess == .denied ? "Not allowed" : "Not asked",
                              isGood: model.wifiNameAccess == .authorised)
                        if model.wifiNameAccess == .notDetermined {
                            Button("Allow…") { model.requestWiFiNameAccess() }
                                .help("Ask macOS for location permission, which Wi-Fi network names and the map use")
                        } else {
                            settingsButton(.location)
                        }
                    }
                }
                .help("Location access is what macOS requires before an app may read the Wi-Fi network name, which Wi-Fi profiles and Wi-Fi status use, and it is used for one rough position read for the home point on the map. Nothing is stored.")
            }
            .settingsAnchor("Location")
            Section("Startup") {
                Toggle("Open eNGF at login", isOn: model.setting(\.launchAtLogin))
                    .infoHelp("Start eNGF when you log in. macOS may ask you to approve it in System Settings, Login Items.", more: "eNGF registers itself as a login item so that it opens after you sign in. macOS may ask you to approve it in System Settings, Login Items; until you do, an Approval needed row shows here and eNGF does not open at login.")
                if model.loginItemStatus == .requiresApproval {
                    LabeledContent("Waiting for approval") { Button("Open System Settings") { model.openLoginItemSettings() } }
                        .help("Open the Login Items pane in System Settings to approve eNGF")
                }
            }
            .settingsAnchor("Startup")
            Section("Files") {
                LabeledContent("Write the hosts file without a password") {
                    HStack {
                        state(model.hostsCanWrite ? "Granted" : "Not granted", isGood: model.hostsCanWrite)
                        if model.hostsCanWrite {
                            Button("Revoke") { Task { await model.revokeHostsAccess() } }
                                .help("Ask for the administrator password again when the hosts file is written")
                        } else {
                            Button("Grant…") { confirmsHostsGrant = true }
                                .help("Let this account write /etc/hosts without a password. Any program that runs as you can then change it, until you revoke.")
                        }
                    }
                }
                .help("Writing /etc/hosts (the hosts editor and its guard) asks for the administrator password each time unless this is granted. Granting adds an entry for this account only, and any program running as you can then change the file, until you revoke.")
            }
            .settingsAnchor("Files")
            Section("Administrator") {
                LabeledContent("Packet captures and flushing the DNS cache") { Text("Password asked each time").foregroundStyle(.secondary) }
                    .help("Packet captures run the system tcpdump and flushing the DNS cache restarts the system resolver cache, so both ask for the administrator password every time. It cannot be saved.")
            }
            .settingsAnchor("Administrator")
        }
        .formStyle(.grouped)
        .task { await model.refreshPermissions() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await model.refreshPermissions() }
        }
        .confirmationDialog("Let this account write the hosts file?", isPresented: $confirmsHostsGrant, titleVisibility: .visible) {
            Button("Grant Access") { Task { await model.grantHostsAccess() } }
            Button("Cancel", role: .cancel) {}
        } message: { Text(AppModel.hostsGrantWarning) }
    }

    private func state(_ text: String, isGood: Bool) -> some View {
        Text(text).foregroundStyle(isGood ? Theme.allowed : Theme.attention)
    }

    private func settingsButton(_ pane: SystemSettingsPane) -> some View {
        Button("Open System Settings") { model.openSystemSettings(pane) }
            .help("Open System Settings to review or change this permission")
    }
}

#Preview("Permissions") {
    PermissionsSettings().environment(AppModel.preview).frame(width: 640, height: 640)
}
