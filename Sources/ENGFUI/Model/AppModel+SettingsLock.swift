import AppKit
import ENGFCore

public enum ChangeOrigin: Sendable, Equatable {
    case app
    case user
    case window
}

extension AppModel {
    public var isSettingsLocked: Bool { (settings.settingsEditingProtected || managedLocksSettings) && !settingsUnlocked }

    public var isContentHidden: Bool { isSettingsLocked && settings.lockHidesContent }

    static let hiddenContentRelockMinutes = 5

    var relockMinutes: Int? {
        if settings.lockAfterMinutes > 0 { return settings.lockAfterMinutes }
        return settings.lockHidesContent ? Self.hiddenContentRelockMinutes : nil
    }

    var locksWithSettingsWindow: Bool { relockMinutes == nil }

    func unlockSettings(_ proof: SettingsUnlock.Granted) {
        settingsUnlocked = true
        recordSuccessfulUnlock()
        scheduleRelock()
    }

    func scheduleRelock() {
        relockTask?.cancel()
        relockTask = nil
        guard settingsUnlocked, let minutes = relockMinutes else { return }
        relockTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(minutes * 60))
            guard !Task.isCancelled else { return }
            self?.lockSettings()
        }
    }

    public func lockSettings() {
        relockTask?.cancel()
        relockTask = nil
        settingsUnlocked = false
    }

    func watchScreenLock() {
        guard screenObservers.isEmpty else { return }
        let lock: @Sendable (Notification) -> Void = { [weak self] _ in Task { @MainActor in self?.lockSettings() } }
        let workspace = NSWorkspace.shared.notificationCenter
        screenObservers = [
            DistributedNotificationCenter.default().addObserver(forName: Notification.Name("com.apple.screenIsLocked"),
                                                                object: nil, queue: .main, using: lock),
            workspace.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main, using: lock),
            workspace.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main, using: lock),
            workspace.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    guard let self, self.recording != nil else { return }
                    self.finishRecording(now: self.clock())
                }
            },
        ]
    }

    func permitsChange(by origin: ChangeOrigin, raisesProtection: Bool = false) -> Bool {
        guard origin != .app, !raisesProtection else { return true }
        if origin == .window, !inputGuard.allowsAction { return false }
        guard isSettingsLocked else { return true }
        fail("Settings are locked", isManaged ? "An administrator must unlock eNGF settings to change this."
                                              : "Unlock eNGF settings with Touch ID or your password to change this.")
        return false
    }
}
