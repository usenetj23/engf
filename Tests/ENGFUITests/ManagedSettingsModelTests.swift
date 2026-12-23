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
