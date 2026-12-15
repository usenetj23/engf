import Foundation
import AppKit

enum SystemSettingsPane: CaseIterable {
    case networkExtensions, notifications, location, localNetwork, network

    var url: URL {
        switch self {
        case .networkExtensions: URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!
        case .notifications: URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!
        case .location: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices")!
        case .localNetwork: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork")!
        case .network: URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension")!
        }
    }
}

extension AppModel {
    func openSystemSettings(_ pane: SystemSettingsPane) { NSWorkspace.shared.open(pane.url) }

    func refreshPermissions() async {
        notificationAccess = await SystemNotifier.access()
        refreshHostsAccess()
        syncLoginItem()
    }

    func requestNotificationAccess() async {
        await SystemNotifier.requestAccess()
        notificationAccess = await SystemNotifier.access()
    }
}
