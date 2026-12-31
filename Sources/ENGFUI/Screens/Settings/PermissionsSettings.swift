import SwiftUI
import AppKit
import ENGFCore

struct PermissionsSettings: View {
    @Environment(AppModel.self) private var model
    @State private var confirmsHostsGrant = false

    var body: some View {
        Form {
            Section(tr("Network")) {
                LabeledContent(tr("Network filter")) {
                    Text(model.status.text).foregroundStyle(model.status.isFiltering ? Theme.allowed : Theme.attention)
                        .multilineTextAlignment(.trailing)
                }
                .help(tr("What the filter extension reports right now. Blocking, rules and alerts need it to be filtering. It runs only from the signed build in /Applications."))
                LabeledContent(tr("Network extensions")) { settingsButton(.networkExtensions) }
                    .help(tr("Where macOS asks you to approve the eNGF filter extension, in System Settings under Login Items & Extensions. The filter and the DNS proxy need that approval."))
                LabeledContent(tr("Local network")) { settingsButton(.localNetwork) }
                    .help(tr("The macOS privacy setting that lets apps reach devices on your network. eNGF’s LAN device discovery (Bonjour browsing) needs it to find devices."))
            }
            .settingsAnchor("Network")
            Section(tr("Notifications")) {
                LabeledContent(tr("Banners and sounds")) {
                    HStack {
                        state(model.notificationAccess == .allowed ? tr("Allowed##access") : model.notificationAccess == .denied ? tr("Not allowed") : tr("Not asked"),
                              isGood: model.notificationAccess == .allowed)
                        if model.notificationAccess == .notDetermined {
                            Button(tr("Allow…")) { Task { await model.requestNotificationAccess() } }
                                .help(tr("Ask macOS for permission to show notifications"))
                        } else {
                            settingsButton(.notifications)
                        }
                    }
                }
                .help(tr("Lets eNGF show notifications for connections that wait for your answer, security findings and new devices, each when its own notification setting is on."))
            }
            .settingsAnchor("Notifications")
            Section(tr("Location")) {
                LabeledContent(tr("Wi-Fi network names and the map")) {
                    HStack {
                        state(model.wifiNameAccess == .authorised ? tr("Allowed##access") : model.wifiNameAccess == .denied ? tr("Not allowed") : tr("Not asked"),
                              isGood: model.wifiNameAccess == .authorised)
                        if model.wifiNameAccess == .notDetermined {
                            Button(tr("Allow…")) { model.requestWiFiNameAccess() }
                                .help(tr("Ask macOS for location permission, which Wi-Fi network names and the map use"))
                        } else {
                            settingsButton(.location)
                        }
                    }
                }
                .help(tr("Location access is what macOS requires before an app may read the Wi-Fi network name, which Wi-Fi profiles and Wi-Fi status use, and it is used for one rough position read for the home point on the map. Nothing is stored."))
            }
            .settingsAnchor("Location")
            Section(tr("Startup")) {
                Toggle(tr("Open eNGF at login"), isOn: model.setting(\.launchAtLogin))
                    .infoHelp(tr("Start eNGF when you log in. macOS may ask you to approve it in System Settings, Login Items."), more: tr("eNGF registers itself as a login item so that it opens after you sign in. macOS may ask you to approve it in System Settings, Login Items; until you do, an Approval needed row shows here and eNGF does not open at login."))
                if model.loginItemStatus == .requiresApproval {
                    LabeledContent(tr("Waiting for approval")) { Button(tr("Open System Settings")) { model.openLoginItemSettings() } }
                        .help(tr("Open the Login Items pane in System Settings to approve eNGF"))
                }
            }
            .settingsAnchor("Startup")
            Section(tr("Files")) {
                LabeledContent(tr("Write the hosts file without a password")) {
                    HStack {
                        state(model.hostsCanWrite ? tr("Granted") : tr("Not granted"), isGood: model.hostsCanWrite)
                        if model.hostsCanWrite {
                            Button(tr("Revoke")) { Task { await model.revokeHostsAccess() } }
                                .help(tr("Ask for the administrator password again when the hosts file is written"))
                        } else {
                            Button(tr("Grant…")) { confirmsHostsGrant = true }
                                .help(tr("Let this account write /etc/hosts without a password. Any program that runs as you can then change it, until you revoke."))
                        }
                    }
                }
                .help(tr("Writing /etc/hosts (the hosts editor and its guard) asks for the administrator password each time unless this is granted. Granting adds an entry for this account only, and any program running as you can then change the file, until you revoke."))
            }
            .settingsAnchor("Files")
            Section(tr("Administrator")) {
                LabeledContent(tr("Packet captures and flushing the DNS cache")) { Text(tr("Password asked each time")).foregroundStyle(.secondary) }
                    .help(tr("Packet captures run the system tcpdump and flushing the DNS cache restarts the system resolver cache, so both ask for the administrator password every time. It cannot be saved."))
            }
            .settingsAnchor("Administrator")
        }
        .formStyle(.grouped)
        .task { await model.refreshPermissions() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await model.refreshPermissions() }
        }
        .confirmationDialog(tr("Let this account write the hosts file?"), isPresented: $confirmsHostsGrant, titleVisibility: .visible) {
            Button(tr("Grant Access")) { Task { await model.grantHostsAccess() } }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { Text(AppModel.hostsGrantWarning) }
    }

    private func state(_ text: String, isGood: Bool) -> some View {
        Text(text).foregroundStyle(isGood ? Theme.allowed : Theme.attention)
    }

    private func settingsButton(_ pane: SystemSettingsPane) -> some View {
        Button(tr("Open System Settings")) { model.openSystemSettings(pane) }
            .help(tr("Open System Settings to review or change this permission"))
    }
}

#Preview("Permissions") {
    PermissionsSettings().environment(AppModel.preview).frame(width: 640, height: 640)
}
