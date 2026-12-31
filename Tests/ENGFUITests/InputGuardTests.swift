import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@Suite("Synthetic input") @MainActor struct InputGuardTests {
    @Test func postedEventsAreRefusedOnlyWhileSwitchedOn() {
        var on = false
        var now: TimeInterval = 100
        let guardian = InputGuard()
        guardian.uptime = { now }
        guardian.start { on }
        #expect(guardian.admits(sender: 4321))
        #expect(guardian.allowsAction)
        on = true
        #expect(!guardian.admits(sender: 4321))
        #expect(!guardian.admits(sender: nil))
        #expect(!guardian.allowsAction)
        #expect(guardian.admits(sender: 0))
        #expect(guardian.allowsAction)
        now += 10
        #expect(!guardian.allowsAction)
    }
}

@Suite("Settings window and the input guard") @MainActor struct SettingsWindowGuardTests {
    @Test func aChangeWithoutARealClickIsRefusedWhileTheGuardIsOn() throws {
        let m = AppModel(store: try Store(location: .memory))
        var now: TimeInterval = 100
        m.inputGuard.uptime = { now }
        m.inputGuard.start { m.settings.ignoreSyntheticInput }
        #expect(m.updateSettingsFromWindow { $0.ignoreSyntheticInput = true })
        #expect(!m.updateSettingsFromWindow { $0.notifyOnSyncOffers = false })
        #expect(m.settings.notifyOnSyncOffers)
        #expect(!m.updateSettingsFromWindow { $0.ignoreSyntheticInput = false })
        #expect(m.settings.ignoreSyntheticInput)
        #expect(m.inputGuard.admits(sender: 0))
        #expect(m.updateSettingsFromWindow { $0.notifyOnSyncOffers = false })
        #expect(!m.settings.notifyOnSyncOffers)
        now += 10
        #expect(!m.updateSettingsFromWindow { $0.notifyOnSyncOffers = true })
    }

    @Test func withTheGuardOffEveryChangeGoesThrough() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.inputGuard.start { m.settings.ignoreSyntheticInput }
        #expect(m.updateSettingsFromWindow { $0.notifyOnSyncOffers = false })
    }
}

@Suite("Protection switches and the input guard") @MainActor struct ProtectionGuardTests {
    @Test func loweringProtectionFromTheSettingsWindowNeedsARealClick() throws {
        let m = AppModel(store: try Store(location: .memory))
        var now: TimeInterval = 100
        m.inputGuard.uptime = { now }
        m.inputGuard.start { m.settings.ignoreSyntheticInput }
        m.updateSettings { $0.ignoreSyntheticInput = true }
        m.setFilterEnabled(true)
        m.setFilterEnabled(false, by: .window)
        #expect(m.filterEnabled)
        m.setMode(.silentAllow, by: .window)
        #expect(m.mode != .silentAllow)
        m.setLockdown(true, by: .window)
        #expect(m.lockdown)
        m.setLockdown(false, by: .window)
        #expect(m.lockdown)
        #expect(m.inputGuard.admits(sender: 0))
        m.setLockdown(false, by: .window)
        #expect(!m.lockdown)
        now += 10
        m.setFilterEnabled(false, by: .window)
        #expect(m.filterEnabled)
        m.setFilterEnabled(false, by: .user)
        #expect(!m.filterEnabled)
    }

    @Test func anEngfctlRestoreNeedsARealClickOnTheConfirmation() async throws {
        let m = AppModel(store: try Store(location: .memory))
        let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [], blocklists: [], settings: AppSettings(), values: [:])
        m.updateSettings { $0.ignoreSyntheticInput = true; $0.commandLineMayChange = true }
        m.inputGuard.uptime = { 100 }
        m.inputGuard.start { m.settings.ignoreSyntheticInput }
        m.isScreenAvailable = { true }
        m.confirmControlRestore = { _, _, _, _ in .approved }
        let changes = try m.controlRestoreLines(backup)
        #expect(await !m.confirmsControlRestore(backup, changing: changes, on: try m.freshTicket()))
        #expect(m.inputGuard.admits(sender: 0))
        #expect(await m.confirmsControlRestore(backup, changing: changes, on: try m.freshTicket()))
    }
}
