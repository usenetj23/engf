import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Managed settings in the app") struct ManagedSettingsModelTests {
    private func model() throws -> (AppModel, URL) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("managed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        let m = AppModel(store: try Store(location: .memory))
        (m.managedFolder, m.managedOwner) = (folder, getuid())
        return (m, folder)
    }

    private func install(_ preferences: [String: Any], in folder: URL) throws {
        let url = ManagedPreferences.url(domain: FilterIPC.appBundleID, in: folder)
        try PropertyListSerialization.data(fromPropertyList: preferences, format: .xml, options: 0).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o644, .modificationDate: Date()], ofItemAtPath: url.path)
    }

    private func remove(in folder: URL) throws {
        try FileManager.default.removeItem(at: ManagedPreferences.url(domain: FilterIPC.appBundleID, in: folder))
    }

    @Test func theManagedModeIsShownAndLockedAndTheUsersComesBack() throws {
        let (m, folder) = try model()
        m.setMode(.alert)
        try install(["Mode": "silentDeny"], in: folder)
        m.refreshManagedSettings()
        #expect(m.mode == .silentDeny && m.managesMode)
        #expect(m.engineConfiguration.mode == .alert)
        m.setMode(.silentAllow, by: .user)
        #expect(m.mode == .silentDeny && m.lastError?.title == AppModel.managedTitle)
        try remove(in: folder)
        let t0 = Date()
        m.clock = { t0 }
        m.refreshManagedSettings()
        #expect(m.mode == .silentDeny && m.managesMode)
        m.clock = { t0 + ManagedState.releaseDelay }
        m.refreshManagedSettings()
        #expect(m.mode == .alert && !m.managesMode)
    }

    @Test func controlsOutsideSettingsUnlockOnlyThroughAuthentication() throws {
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../Sources").standardizedFileURL
        let files = try #require(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL })
        let callers = try files.filter { $0.pathExtension == "swift" }.filter { try String(contentsOf: $0, encoding: .utf8).contains(".unlockSettings(") }
        #expect(callers.map(\.lastPathComponent) == ["SettingsScreen.swift"])
        let header = try String(contentsOf: sources.appendingPathComponent("ENGFUI/MenuBar/MenuBarHeader.swift"), encoding: .utf8)
        #expect(header.components(separatedBy: "SettingsUnlock.request(model)").count == 3)
    }

    @Test func enforcedSettingsRefuseTheSwitchesThatLetEverythingThrough() throws {
        let (m, folder) = try model()
        try install(["Rules": [["action": "deny", "domain": "example.com"]]], in: folder)
        m.refreshManagedSettings()
        m.setFilterEnabled(false, by: .user)
        #expect(m.filterEnabled)
        m.setMonitorOnly(true, by: .user)
        #expect(!m.monitorOnly)
        m.pauseProtection(for: 60, by: .user)
        #expect(m.pause == nil)
    }

    @Test func aRefusedFileIsShownWithItsReasonAndLocksForAnAdministrator() throws {
        let (m, folder) = try model()
        try install(["Mode": "silentDeny", "Rules": [["action": "nope"]]], in: folder)
        m.refreshManagedSettings()
        #expect(m.managedSettings == nil && m.managedRefusal?.contains("action") == true && m.isManaged)
        try install(["LockSettings": true, "DisableUninstall": true], in: folder)
        m.refreshManagedSettings()
        #expect(m.managedRefusal == nil && m.isSettingsLocked && m.uninstallIsDisabled)
    }

    @Test func afterARestartTheFilterStillKnowsWhatARefusedFileHeld() async throws {
        let (m, folder) = try model()
        m.mode = .silentAllow
        try install(["Rules": [["action": "nope"]]], in: folder)
        m.heldManagedSettings = { Data(#"{"Mode":"silentDeny","DisableUninstall":true}"#.utf8) }
        m.settingsUnlocked = true
        m.refreshManagedSettings()
        while m.managedSettings == nil { try await Task.sleep(for: .milliseconds(5)) }
        #expect(m.mode == .silentDeny && m.uninstallIsDisabled && m.managedEnforces && m.managedRefusal != nil && !m.settingsUnlocked)
        #expect(m.engineConfiguration.mode == .silentAllow)
        #expect(!m.managedLocksSettings)
        m.setFilterEnabled(false, by: .user)
        #expect(m.filterEnabled)
    }

    @Test func anAnswerOfTheFilterThatComesLateLocksToo() async throws {
        let (m, folder) = try model()
        try install(["Rules": [["action": "nope"]]], in: folder)
        m.refreshManagedSettings()
        m.settingsUnlocked = true
        m.heldManagedSettings = { Data(#"{"LockSettings":true}"#.utf8) }
        m.refreshManagedSettings()
        while m.managedSettings == nil { try await Task.sleep(for: .milliseconds(5)) }
        #expect(!m.settingsUnlocked && m.isSettingsLocked)
    }

    @Test func withNothingKnownARefusedFileKeepsTheLockUntilAGoodReading() async throws {
        let (m, folder) = try model()
        try install(["Rules": [["action": "nope"]]], in: folder)
        m.heldManagedSettings = { nil }
        m.refreshManagedSettings()
        try await Task.sleep(for: .milliseconds(50))
        #expect(m.managedSettings == nil && m.isSettingsLocked)
        m.setFilterEnabled(false, by: .user)
        m.setMode(.silentAllow, by: .user)
        #expect(m.filterEnabled && m.mode == .alert)
        #expect(!m.mayUnlock(byAdministrator: false) && m.mayUnlock(byAdministrator: true))
        try install(["Mode": "alert"], in: folder)
        m.refreshManagedSettings()
        #expect(!m.isSettingsLocked && m.managedRefusal == nil)
        try install(["Rules": [["action": "nope"]]], in: folder)
        m.refreshManagedSettings()
        #expect(!m.isSettingsLocked && m.managesMode, "the last valid settings are known and have no lock")
    }

    @Test func oneRefusedProfileAfterAnotherLeavesNoGapInTheLock() throws {
        let (m, folder) = try model()
        let t0 = Date()
        m.clock = { t0 }
        try install(["Rules": [["action": "nope"]]], in: folder)
        m.refreshManagedSettings()
        try remove(in: folder)
        m.refreshManagedSettings()
        #expect(m.isSettingsLocked && !m.mayUnlock(byAdministrator: false))
        m.clock = { t0 + 5 }
        try install(["Mode": "nope"], in: folder)
        m.refreshManagedSettings()
        #expect(m.isSettingsLocked && m.managedRefusal?.contains("Mode must be") == true)
        try remove(in: folder)
        m.refreshManagedSettings()
        m.clock = { t0 + 5 + ManagedState.releaseDelay }
        m.refreshManagedSettings()
        #expect(!m.isSettingsLocked && !m.isManaged)
    }

    @Test func aRefusedFileIsReadAgainWithoutLockingAgain() throws {
        let (m, folder) = try model()
        let t0 = Date()
        m.clock = { t0 }
        try install(["Mode": "silentDeny"], in: folder)
        m.managedOwner = getuid() + 1
        m.refreshManagedSettings()
        #expect(m.managedRefusal != nil && m.isSettingsLocked)
        m.settingsUnlocked = true
        m.clock = { t0 + 60 }
        m.refreshManagedSettings()
        #expect(m.settingsUnlocked, "the same refusal is nothing new")
        m.managedOwner = getuid()
        m.clock = { t0 + 119 }
        m.refreshManagedSettings()
        #expect(m.managedRefusal != nil)
        m.clock = { t0 + 120 }
        m.refreshManagedSettings()
        #expect(m.managedRefusal == nil && m.mode == .silentDeny && !m.settingsUnlocked)
    }

    @Test func aProfileThatCameWhileUninstallAskedStopsIt() async throws {
        final class Uninstaller: AppUninstaller {
            var runs = 0
            func uninstall(keepingData: Bool) async { runs += 1 }
        }
        let (m, folder) = try model()
        let uninstaller = Uninstaller()
        m.uninstaller = uninstaller
        await m.uninstall { nil }
        #expect(uninstaller.runs == 0)
        await m.uninstall {
            try? self.install(["DisableUninstall": true], in: folder)
            m.refreshManagedSettings()
            return false
        }
        #expect(uninstaller.runs == 0 && m.lastError?.title == AppModel.managedTitle)
        try install(["Mode": "alert"], in: folder)
        m.refreshManagedSettings()
        await m.uninstall { true }
        #expect(uninstaller.runs == 1)
    }

    @Test(arguments: [OperatingMode.silentAllow, .alert]) func aRiskyChangePutBackUnderAProfileStaysTheUsersOwn(managed: OperatingMode) throws {
        let (m, folder) = try model()
        let t0 = Date()
        m.clock = { t0 }
        m.pushConfiguration()
        m.setMode(.silentDeny, by: .window)
        #expect(m.revertWindow != nil)
        try install(["Mode": managed.rawValue], in: folder)
        m.refreshManagedSettings()
        m.revertRiskyChange()
        #expect(m.mode == managed && m.managesMode && m.modeUnderManagement == .alert)
        try remove(in: folder)
        m.refreshManagedSettings()
        m.clock = { t0 + ManagedState.releaseDelay }
        m.refreshManagedSettings()
        #expect(m.mode == .alert)
    }

    @Test func engfctlSaysThatTheModeIsManaged() async throws {
        let (m, folder) = try model()
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        try install(["Mode": "silentDeny"], in: folder)
        m.refreshManagedSettings()
        for line in [["settings", "set", "mode", "allow"], ["mode", "set", "allow"]] {
            let answer = await m.handleControl(try #require(ControlRequest(arguments: line)))
            #expect(!answer.ok && answer.output.contains("organization"), "\(line): \(answer.output)")
        }
        #expect(m.mode == .silentDeny && m.modeUnderManagement == .alert && m.lastError == nil)
    }

    @Test func engfctlLeavesTheMessageOfTheWindow() async throws {
        let (m, folder) = try model()
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        let shown = ModelError(title: "Shown", message: "in the window")
        m.lastError = shown
        #expect(m.controlSet("mode", to: "deny").ok && m.mode == .silentDeny && m.lastError == shown)
        #expect(!m.controlSet("mode", to: "nope").ok && m.lastError == shown)
        try install(["Mode": "alert"], in: folder)
        m.refreshManagedSettings()
        #expect(m.controlSet("mode", to: "allow").output.contains("organization") && m.lastError == shown)
        m.lastError = nil
        #expect(!m.controlSet("mode", to: "allow").ok && m.lastError == nil)
    }

    @Test func rulesOfAnotherMacAreLeftOutOfAnExport() throws {
        let (m, _) = try model()
        m.updateSettings { $0.ruleSyncID = "HERE" }
        var foreign = RuleGroup(name: "Theirs")
        foreign.machineID = "THERE"
        let group = RuleGroup(name: "Mine")
        m.groups = [group, foreign]
        func rule(_ host: String, _ machine: String?, _ group: RuleGroup) -> Rule {
            var rule = Rule(action: .allow, condition: RuleCondition(server: .host(host)), groupID: group.id)
            rule.machineID = machine
            return rule
        }
        m.rules = [rule("a.example", nil, group), rule("b.example", "HERE", group), rule("c.example", "THERE", group), rule("d.example", nil, foreign)]
        let made = m.managedExport(mode: nil, locksSettings: false, disablesUninstall: false, groupIDs: [group.id, foreign.id])
        #expect(made.settings.rules.map(\.server) == [.host("a.example"), .host("b.example")] && made.leftOut == 2)
    }

    @Test func anExportCarriesOnlyTheRulesAProfileCanAndReadsBack() throws {
        let (m, _) = try model()
        let group = RuleGroup(name: "Mine")
        m.groups = [group]
        var simple = Rule(action: .deny, condition: RuleCondition(server: .domain("Example.COM"), port: .range(80, 80)), groupID: group.id)
        simple.name = "No example"
        var scheduled = Rule(action: .deny, condition: RuleCondition(server: .host("a.example")), groupID: group.id)
        scheduled.scheduleID = UUID()
        let asking = Rule(action: .ask, condition: RuleCondition(server: .host("b.example")), groupID: group.id)
        var exception = Rule(action: .allow, condition: RuleCondition(server: .host("c.example")), groupID: group.id)
        exception.exceptionForBlocklistID = UUID()
        var extra = Rule(action: .deny, condition: RuleCondition(server: .host("d.example")), groupID: group.id)
        extra.extras = RuleExtras(alert: true)
        let noTeam = Rule(action: .deny, condition: RuleCondition(app: .app(AppRef(name: "Example", bundleID: "com.example.app")), server: .host("e.example")),
                          groupID: group.id)
        m.rules = [simple, scheduled, asking, exception, extra, noTeam]
        let made = m.managedExport(mode: .silentDeny, locksSettings: true, disablesUninstall: false, groupIDs: [group.id])
        #expect(made.leftOut == 5)
        #expect(made.settings.rules == [.init(action: .deny, server: .domain("example.com"), port: .single(80), name: "No example")])
        let profile = try made.settings.profile(domain: FilterIPC.appBundleID)
        let root = try #require(try PropertyListSerialization.propertyList(from: profile, format: nil) as? [String: Any])
        #expect(root["PayloadScope"] as? String == "System")
        let payload = try #require((root["PayloadContent"] as? [[String: Any]])?.first)
        let forced = try #require(((payload["PayloadContent"] as? [String: Any])?[FilterIPC.appBundleID] as? [String: Any])?["Forced"] as? [[String: Any]])
        let keys = try #require(forced.first?["mcx_preference_settings"] as? [String: Any])
        #expect(ManagedSettings.check(keys) == .success(made.settings))
    }
}
