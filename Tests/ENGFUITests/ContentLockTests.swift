import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Content lock") @MainActor struct ContentLockTests {
    @Test func hidesOnlyWhileLockedAndAskedTo() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.updateSettings { $0.settingsEditingProtected = true }
        model.lockSettings()
        #expect(!model.isContentHidden)
        #expect(await model.handleControl(ControlRequest(command: .rulesList)).ok)
        model.updateSettings { $0.lockHidesContent = true }
        #expect(model.isContentHidden)
        #expect(await model.handleControl(ControlRequest(command: .rulesList)).ok == false)
        model.unlockSettings()
        #expect(!model.isContentHidden)
        model.lockSettings()
        #expect(model.isContentHidden)
    }

    @Test func monitoringAndAProfileSwitchFromTheUserNeedTheLockOpen() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let other = model.addProfile(name: "Other")
        let before = model.activeProfileID
        model.updateSettings { $0.settingsEditingProtected = true }
        model.lockSettings()
        model.setMonitorOnly(true, by: .user)
        model.switchProfile(other.id, by: .user)
        #expect(!model.monitorOnly && model.activeProfileID == before)
        model.switchProfile(other.id)
        #expect(model.activeProfileID == other.id)
        model.setMonitorOnly(true)
        model.setMonitorOnly(false, by: .user)
        #expect(!model.monitorOnly)
    }

    @Test func statusLeavesTheProfileNameOutWhileContentIsHidden() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let office = model.addProfile(name: "Office")
        model.switchProfile(office.id)
        #expect(try model.runShortcut(.status).contains("Office"))
        model.updateSettings { $0.settingsEditingProtected = true; $0.lockHidesContent = true }
        model.lockSettings()
        #expect(!(try model.runShortcut(.status)).contains("Office"))
        let status = await model.handleControl(ControlRequest(command: .status))
        #expect(status.ok && !status.output.contains("Office"))
    }

    @Test func hiddenContentWithNeverStillRelocksAfterAWhile() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.updateSettings { $0.settingsEditingProtected = true; $0.lockHidesContent = true }
        model.lockSettings()
        #expect(model.settings.lockAfterMinutes == 0)
        #expect(model.relockMinutes == AppModel.hiddenContentRelockMinutes)
        model.unlockSettings()
        #expect(model.relockTask != nil)
        model.updateSettings { $0.lockHidesContent = false }
        #expect(model.relockMinutes == nil)
        #expect(model.relockTask == nil)
    }

    @Test func closingSettingsLocksOnlyWithoutACountdown() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.updateSettings { $0.settingsEditingProtected = true }
        #expect(model.locksWithSettingsWindow)
        model.updateSettings { $0.lockAfterMinutes = 60 }
        #expect(!model.locksWithSettingsWindow)
        model.updateSettings { $0.lockAfterMinutes = 0; $0.lockHidesContent = true }
        #expect(!model.locksWithSettingsWindow)
    }

    @Test func changingTheTimeWhileUnlockedReschedulesTheRelock() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.updateSettings { $0.settingsEditingProtected = true }
        model.lockSettings()
        model.unlockSettings()
        #expect(model.relockTask == nil)
        model.updateSettings(by: .user) { $0.lockAfterMinutes = 10 }
        #expect(model.relockMinutes == 10)
        #expect(model.relockTask != nil)
        model.updateSettings(by: .user) { $0.lockAfterMinutes = 0 }
        #expect(model.relockTask == nil)
        model.lockSettings()
        #expect(model.relockTask == nil)
    }
}
