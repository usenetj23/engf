import Foundation
import Testing
@testable import ENGFCore

@Suite("Backup of all settings") struct SettingsBackupTests {
    private func filled() async throws -> (Store, Rule, Blocklist) {
        let store = try Store(location: .memory)
        let group = RuleGroup(name: "Mine")
        let rule = Rule(action: .deny, condition: RuleCondition(server: .domain("example.com")), groupID: group.id)
        let list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"), entries: [BlocklistEntry("ads.example.com")!])
        try await store.save(groups: [group])
        try await store.save(rules: [rule])
        try await store.save(blocklist: list)
        try await store.setSetting(StoreKey.schedules, "[]")
        try await store.setSetting(StoreKey.threatIntelCache, "cache")
        var settings = AppSettings()
        settings.historyRetentionDays = 30; settings.unusedRuleDays = 30
        settings.threatIntelAPIKey = "secret-key"
        settings.webhookURL = "https://hooks.example.com/secret"
        settings.shortcutsMayLowerProtection = true
        try await store.saveAppSettings(settings)
        return (store, rule, list)
    }

    @Test func encryptionOfTheSavedConfigurationAndHiddenAppsStayWithThisMac() {
        var local = AppSettings()
        local.encryptSavedConfiguration = true
        local.hiddenApps = [HiddenApp(id: "com.example.chat", name: "Chat")]
        var foreign = AppSettings()
        foreign.encryptSavedConfiguration = false
        foreign.hiddenApps = []
        let kept = foreign.keepingLocal(from: local)
        #expect(kept.encryptSavedConfiguration)
        #expect(kept.hiddenApps == local.hiddenApps)
    }

    @Test func packetCaptureModeAndItsAccessRulesStayWithThisMac() {
        let local = AppSettings()
        var foreign = AppSettings()
        foreign.captureAccessMode = .enforce
        foreign.captureAccessRules = [CaptureAccessRule(path: "/opt/tool", allow: true)]
        let kept = foreign.keepingLocal(from: local)
        #expect(kept.captureAccessMode == .off)
        #expect(kept.captureAccessRules.isEmpty)
        var enforcing = AppSettings()
        enforcing.captureAccessMode = .enforce
        #expect(AppSettings().keepingLocal(from: enforcing).captureAccessMode == .enforce)
    }

    @Test func updatingTheDoHListStaysWithThisMac() {
        var foreign = AppSettings()
        foreign.updatesDoHList = true
        foreign.checksKnownFlaws = true
        foreign.asksNewServersOfFlawed = true
        let kept = foreign.keepingLocal(from: AppSettings())
        #expect(!kept.updatesDoHList && !kept.checksKnownFlaws && !kept.asksNewServersOfFlawed)
    }

    @Test func nameRedirectionAndSinkholeAndLookupsStayLocal() {
        var local = AppSettings()
        local.dnsOverrides = ["127.0.0.1 keep.example"]
        local.dnsSinkholeAddress = "127.0.0.1"
        local.lookUpPopularity = false
        var foreign = AppSettings()
        foreign.dnsOverrides = ["10.0.0.1 bank.example"]
        foreign.dnsSinkholeAddress = "10.0.0.1"
        foreign.lookUpPopularity = true
        let kept = foreign.keepingLocal(from: local)
        #expect(kept.dnsOverrides == local.dnsOverrides)
        #expect(kept.dnsSinkholeAddress == "127.0.0.1")
        #expect(!kept.lookUpPopularity)
    }

    @Test func rulesListsAndSettingsComeBack() async throws {
        let (source, rule, list) = try await filled()
        let data = try await source.backup().encoded()
        let target = try Store(location: .memory)
        let old = RuleGroup(name: "Old")
        try await target.save(groups: [old])
        try await target.restore(SettingsBackup.decode(data))
        let found = try await target.loadSnapshot()
        #expect(found.rules.map(\.id) == [rule.id])
        #expect(found.groups.map(\.name) == ["Mine"])
        #expect(found.blocklists.first?.entries == list.entries)
        #expect(try await target.setting(StoreKey.schedules) == "[]")
        #expect(try await target.loadAppSettings().unusedRuleDays == 30)
        #expect(try await target.loadAppSettings().historyRetentionDays == AppSettings().historyRetentionDays, "this Mac's history is not cut")
    }

    @Test func keysAddressesAndPermissionsNeitherTravelNorChange() async throws {
        let (source, _, _) = try await filled()
        let data = try await source.backup().encoded()
        let text = String(decoding: data, as: UTF8.self)
        #expect(!text.contains("secret-key") && !text.contains("hooks.example.com") && !text.contains("cache"))

        let target = try Store(location: .memory)
        var own = AppSettings()
        own.webhookURL = "https://own.example.org/hook"
        own.settingsEditingProtected = true
        try await target.saveAppSettings(own)
        try await target.setSetting(StoreKey.mode, "silentDeny")
        var backup = try SettingsBackup.decode(data)
        backup.settings.shortcutsMayLowerProtection = true
        backup.settings.commandLineEnabled = true
        backup.settings.webhookURL = "https://attacker.example/hook"
        backup.values[StoreKey.mode] = "silentAllow"
        try await target.restore(backup)
        let kept = try await target.loadAppSettings()
        #expect(kept.webhookURL == "https://own.example.org/hook")
        #expect(kept.settingsEditingProtected && !kept.shortcutsMayLowerProtection && !kept.commandLineEnabled)
        #expect(try await target.setting(StoreKey.mode) == "silentDeny")
    }

    @Test func aBrokenOrNewerFileIsRefused() async throws {
        #expect(throws: (any Error).self) { try SettingsBackup.decode(Data("{}".utf8)) }
        let (source, _, _) = try await filled()
        var backup = try await source.backup()
        backup.version = SettingsBackup.currentVersion + 1
        let newer = try backup.encoded()
        #expect(throws: (any Error).self) { try SettingsBackup.decode(newer) }
        backup.version = 1
        backup.rules[0].groupID = UUID()
        let orphaned = try backup.encoded()
        #expect(throws: (any Error).self) { try SettingsBackup.decode(orphaned) }
    }
}
