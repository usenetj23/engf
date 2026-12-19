import Foundation
import AppKit
import ENGFCore

enum SystemSettingsPane: String, CaseIterable {
    case networkExtensions, notifications, location, localNetwork, network, sharing, firewall
    case softwareUpdate, appleAccount, airDrop, dateTime, timeMachine, appleIntelligence, siri, analytics, advertising
    case security, fileVault, fullDiskAccess, desktopDock, spotlight, lockScreen, energy, users, controlCenter, displays
    case touchID, gameCenter, wallet, internetAccounts

    init?(benchmarkPane name: String) { self.init(rawValue: name) }

    init(_ pane: MacSettingsPane) {
        switch pane {
        case .sharing: self = .sharing
        case .firewall: self = .firewall
        }
    }

    var url: URL {
        switch self {
        case .networkExtensions: URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!
        case .notifications: URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!
        case .location: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices")!
        case .localNetwork: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork")!
        case .network: URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension")!
        case .sharing: URL(string: "x-apple.systempreferences:com.apple.Sharing-Settings.extension")!
        case .firewall: URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall")!
        case .softwareUpdate: URL(string: "x-apple.systempreferences:com.apple.Software-Update-Settings.extension")!
        case .appleAccount: URL(string: "x-apple.systempreferences:com.apple.systempreferences.AppleIDSettings")!
        case .airDrop: URL(string: "x-apple.systempreferences:com.apple.AirDrop-Handoff-Settings.extension")!
        case .dateTime: URL(string: "x-apple.systempreferences:com.apple.Date-Time-Settings.extension")!
        case .timeMachine: URL(string: "x-apple.systempreferences:com.apple.Time-Machine-Settings.extension")!
        case .appleIntelligence: URL(string: "x-apple.systempreferences:com.apple.Siri-Settings.extension")!
        case .siri: URL(string: "x-apple.systempreferences:com.apple.Siri-Settings.extension?Siri")!
        case .analytics: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Analytics")!
        case .advertising: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Advertising")!
        case .security: URL(string: "x-apple.systempreferences:com.apple.preference.security?Security")!
        case .fileVault: URL(string: "x-apple.systempreferences:com.apple.preference.security?FileVault")!
        case .fullDiskAccess: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!
        case .desktopDock: URL(string: "x-apple.systempreferences:com.apple.Desktop-Settings.extension")!
        case .spotlight: URL(string: "x-apple.systempreferences:com.apple.Spotlight-Settings.extension")!
        case .lockScreen: URL(string: "x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension")!
        case .energy: URL(string: "x-apple.systempreferences:com.apple.Battery-Settings.extension")!
        case .users: URL(string: "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension")!
        case .controlCenter: URL(string: "x-apple.systempreferences:com.apple.ControlCenter-Settings.extension")!
        case .displays: URL(string: "x-apple.systempreferences:com.apple.Displays-Settings.extension")!
        case .touchID: URL(string: "x-apple.systempreferences:com.apple.Touch-ID-Settings.extension")!
        case .gameCenter: URL(string: "x-apple.systempreferences:com.apple.Game-Center-Settings.extension")!
        case .wallet: URL(string: "x-apple.systempreferences:com.apple.WalletSettingsExtension")!
        case .internetAccounts: URL(string: "x-apple.systempreferences:com.apple.Internet-Accounts-Settings.extension")!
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
