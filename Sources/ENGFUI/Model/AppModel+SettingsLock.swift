import Foundation
import ENGFCore

public enum ChangeOrigin: Sendable, Equatable {
    case app
    case user
}

extension AppModel {
    public var isSettingsLocked: Bool { settings.settingsEditingProtected && !settingsUnlocked }

    public func unlockSettings() { settingsUnlocked = true }

    public func lockSettings() { settingsUnlocked = false }

    func permitsChange(by origin: ChangeOrigin, raisesProtection: Bool = false) -> Bool {
        guard origin == .user, isSettingsLocked, !raisesProtection else { return true }
        fail("Settings are locked", "Unlock eNGF settings with Touch ID or your password to change this.")
        return false
    }
}
