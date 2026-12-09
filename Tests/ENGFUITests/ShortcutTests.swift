import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Shortcuts actions") struct ShortcutTests {
    private func model() -> AppModel {
        let m = AppModel.preview
        m.setMode(.alert)
        return m
    }

    @Test func tighteningNeedsNoPermission() throws {
        let m = model()
        try m.runShortcut(.setLockdown(true))
        try m.runShortcut(.setMode(.silentDeny))
        #expect(m.lockdown && m.mode == .silentDeny)
    }

    @Test(arguments: [ShortcutAction.setMode(.silentAllow), .pause(minutes: 5), .setLockdown(false)])
    func looseningIsRefusedByDefault(action: ShortcutAction) {
        let m = model()
        m.setLockdown(true)
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.runShortcut(action) }
        #expect(m.lockdown && m.mode == .alert && m.pause == nil)
    }

    @Test func looseningWorksOnceAllowed() throws {
        let m = model()
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        m.setLockdown(true)
        try m.runShortcut(.setLockdown(false))
        try m.runShortcut(.setMode(.silentAllow))
        #expect(!m.lockdown && m.mode == .silentAllow)
    }

    @Test func theSettingsLockStillApplies() throws {
        let m = model()
        m.updateSettings { $0.shortcutsMayLowerProtection = true; $0.settingsEditingProtected = true }
        m.lockSettings()
        #expect(throws: ShortcutError.settingsLocked) { try m.runShortcut(.setMode(.silentAllow)) }
        #expect(throws: ShortcutError.settingsLocked) { try m.runShortcut(.setMode(.silentDeny)) }
        #expect(m.mode == .alert)
        try m.runShortcut(.setLockdown(true))
        #expect(m.lockdown)
        #expect(throws: ShortcutError.settingsLocked) { try m.runShortcut(.setLockdown(false)) }
    }

    @Test func anyProfileSwitchCountsAsLoosening() throws {
        let m = model()
        let strict = Profile(name: "Cafe", mode: .silentDeny)
        m.profiles.append(strict)
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.runShortcut(.switchProfile(strict.id)) }
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        try m.runShortcut(.switchProfile(strict.id))
        #expect(m.activeProfileID == strict.id)
        #expect(throws: ShortcutError.unknownProfile) { try m.runShortcut(.switchProfile(UUID())) }
    }

    @Test(arguments: [0, -1, 1_441])
    func pauseNeedsASensibleTime(minutes: Int) {
        let m = model()
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        #expect(throws: ShortcutError.badDuration) { try m.runShortcut(.pause(minutes: minutes)) }
        #expect(m.pause == nil)
    }

    @Test func statusReportsTheFilterTextVerbatim() throws {
        let m = model()
        let lines = try m.runShortcut(.status).split(separator: "\n").map(String.init)
        #expect(lines.first == m.status.text && lines.count == 4)
    }

    @Test func theSwitchSurvivesSaving() throws {
        var settings = AppSettings()
        #expect(!settings.shortcutsMayLowerProtection)
        settings.shortcutsMayLowerProtection = true
        #expect(try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings)).shortcutsMayLowerProtection)
    }
}
