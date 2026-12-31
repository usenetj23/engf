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
        guard mayUnlock(byAdministrator: proof.isAdministrator) else { return }
        settingsUnlocked = true
        recordSuccessfulUnlock()
        scheduleRelock()
    }

    func mayUnlock(byAdministrator: Bool) -> Bool { byAdministrator || !isManaged }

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

    func permitsChange(by origin: ChangeOrigin, raisesProtection: Bool = false) -> Bool { permits(.other(raisesProtection: raisesProtection), by: origin) }

    func permits(_ change: ProtectionGate.Change, by origin: ChangeOrigin) -> Bool {
        var facts: ProtectionGate.Facts = []
        if isSettingsLocked { facts.insert(.locked) }
        if origin == .window, inputGuard.allowsAction { facts.insert(.byHand) }
        if managedEnforces { facts.insert(.managedEnforces) }
        if managesMode { facts.insert(.managesMode) }
        switch ProtectionGate.judge(change, by: origin.gated, facts) {
        case .allowed: return true
        case .managed: _ = refusesManagedChange(true, by: .user)
        case .notByHand: break
        case .locked: fail(tr("Settings are locked"), isManaged ? tr("An administrator must unlock eNGF settings to change this.")
                                                                : tr("Unlock eNGF settings with Touch ID or your password to change this."))
        }
        return false
    }
}

extension ChangeOrigin {
    var gated: ProtectionGate.Origin {
        switch self { case .app: .app; case .user: .user; case .window: .window }
    }
}
