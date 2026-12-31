import Foundation
import AppKit
import ENGFCore

extension AppModel {
    private func noteKey(_ ref: AppRef) -> String { ref.bundleID ?? ref.path ?? ref.name }

    public func note(for ref: AppRef) -> String { settings.appNotes[noteKey(ref)] ?? "" }

    public func setNote(_ note: String, for ref: AppRef) {
        updateSettings { $0.appNotes[noteKey(ref)] = note.isEmpty ? nil : note }
    }

    public func updateSettings(by origin: ChangeOrigin = .app, _ change: (inout AppSettings) -> Void) {
        let before = settings
        var after = before
        change(&after)
        guard after != before, permitsChange(by: origin) else { return }
        if after.launchAtLogin != before.launchAtLogin { after.launchAtLogin = applyLoginItem(after.launchAtLogin) }
        guard after != before else { return }
        if after.settingsEditingProtected && !before.settingsEditingProtected { settingsUnlocked = true }
        let effects = SettingsEffects(from: before, to: after)
        if effects.togglesLocations {
            dataVersion &+= 1
            if !after.showLocations && monitorGrouping == .countries { monitorGrouping = .apps }
        }
        settings = after
        if origin != .app { noteSetAnew(from: before) }
        if origin != .app { noteConfigurationChange(.settings) }
        if settingsUnlocked, after.settingsEditingProtected,
           after.lockAfterMinutes != before.lockAfterMinutes || after.lockHidesContent != before.lockHidesContent
            || !before.settingsEditingProtected { scheduleRelock() }
        follow(effects, before: before)
        if origin != .app { heldSettingKeys.remove(StoreKey.appSettings) }
        persistSettings(replacing: before)
        onSettingsChanged?(settings)
    }

    private func follow(_ effects: SettingsEffects, before: AppSettings) {
        if effects.reconfiguresFilter { pushConfiguration() }
        if effects.changesHomeSource { syncHomeLocator() } else { refreshHomeLocation() }
        if effects.changesTripwires { applyTripwireSettings() }
        if settings.switchProfilesAutomatically, !before.switchProfilesAutomatically { reselectProfileForNetwork() }
        if effects.restartsResolver { refreshDNSResolver() }
        if effects.changesCaptureAccess {
            syncCaptureAccess()
            noteAddedLaunchRules(before: before)
        }
        if before.newAppsLetThrough, !settings.newAppsLetThrough || settings.newAppReportDays == 0 { endLettingNewAppsThrough() }
        syncControlServer()
        if effects.reconnectsSyslog { syncSyslog() } else if effects.changesForwarding { syncAuditForwarding() }
        if effects.endsAlerts, let queue = alertQueue {
            releaseUnasked(queue.alerts.flatMap { queue.resolve($0) })
        }
    }

    private func applyLoginItem(_ wanted: Bool) -> Bool {
        do {
            try loginItem.setEnabled(wanted)
        } catch {
            fail(wanted ? tr("Couldn’t open eNGF at login") : tr("Couldn’t remove eNGF from login items"), error.localizedDescription)
        }
        loginItemStatus = loginItem.status
        return loginItemStatus.isOn
    }

    public func syncLoginItem() {
        let status = loginItem.status
        loginItemStatus = status
        guard status.isOn != settings.launchAtLogin else { return }
        settings.launchAtLogin = status.isOn
        persistSettings(replacing: settings)
    }

    public func openLoginItemSettings() { loginItem.openSystemSettings() }

    public var geoIPFolderURL: URL {
        Store.defaultURL().deletingLastPathComponent().appendingPathComponent("GeoIP", isDirectory: true)
    }

    public func revealGeoIPFolder() {
        let folder = geoIPFolderURL
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        } catch {
            fail(tr("Couldn’t open the GeoIP folder"), error.localizedDescription)
            return
        }
        NSWorkspace.shared.open(folder)
    }

    public func requestWiFiNameAccess() { networkWatcher?.requestAccess() }

    public func openLocationPrivacySettings() {
        guard let pane = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") else { return }
        NSWorkspace.shared.open(pane)
    }
}
