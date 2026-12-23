@testable import ENGFUI

extension AppModel {
    func unlockSettings() {
        settingsUnlocked = true
        recordSuccessfulUnlock()
        scheduleRelock()
    }
}
