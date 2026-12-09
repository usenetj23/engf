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
                LabeledContent("Network extensions") { settingsButton(.networkExtensions) }
                LabeledContent("Local network") { settingsButton(.localNetwork) }
            }
            Section("Notifications") {
                LabeledContent("Banners and sounds") {
                    HStack {
                        state(model.notificationAccess == .allowed ? "Allowed" : model.notificationAccess == .denied ? "Not allowed" : "Not asked",
                              isGood: model.notificationAccess == .allowed)
                        if model.notificationAccess == .notDetermined {
                            Button("Allow…") { Task { await model.requestNotificationAccess() } }
                        } else {
                            settingsButton(.notifications)
                        }
                    }
                }
            }
            Section("Location") {
                LabeledContent("Wi-Fi network names and the map") {
                    HStack {
                        state(model.wifiNameAccess == .authorised ? "Allowed" : model.wifiNameAccess == .denied ? "Not allowed" : "Not asked",
                              isGood: model.wifiNameAccess == .authorised)
                        if model.wifiNameAccess == .notDetermined {
                            Button("Allow…") { model.requestWiFiNameAccess() }
                        } else {
                            settingsButton(.location)
                        }
                    }
                }
            }
            Section("Startup") {
                Toggle("Open eNGF at login", isOn: model.setting(\.launchAtLogin))
                if model.loginItemStatus == .requiresApproval {
                    LabeledContent("Waiting for approval") { Button("Open System Settings") { model.openLoginItemSettings() } }
                }
            }
            Section("Files") {
                LabeledContent("Write the hosts file without a password") {
                    HStack {
                        state(model.hostsCanWrite ? "Granted" : "Not granted", isGood: model.hostsCanWrite)
                        if model.hostsCanWrite {
                            Button("Revoke") { Task { await model.revokeHostsAccess() } }
                        } else {
                            Button("Grant…") { confirmsHostsGrant = true }
                        }
                    }
                }
            }
            Section("Administrator") {
                LabeledContent("Packet captures and flushing the DNS cache") { Text("Password asked each time").foregroundStyle(.secondary) }
            }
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
    }
}

#Preview("Permissions") {
    PermissionsSettings().environment(AppModel.preview).frame(width: 640, height: 640)
}
