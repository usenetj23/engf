import Foundation
import Testing
@testable import ENGFCore

@Suite("Backup with keys") struct KeyedBackupTests {
    private func sample() -> KeyedBackup {
        let group = RuleGroup(name: "Apps")
        var settings = AppSettings()
        settings.threatIntelProvider = .abuseipdb
        settings.threatIntelAPIKey = "intel-key"
        settings.shodanAPIKey = "shodan-key"
        let backup = SettingsBackup(groups: [group], rules: [], appGroups: [], profiles: [], blocklists: [], settings: settings, values: [:])
        return KeyedBackup(backup: backup, feedKeys: [UUID(): "feed-key"], aiKeys: [UUID(): "ai-key"])
    }
    private let password = "correct horse battery"

    @Test func roundTripKeepsTheKeys() throws {
        let sealed = try KeyedBackupFile.seal(sample(), password: password)
        #expect(KeyedBackupFile.isKeyedBackup(sealed))
        #expect(sealed.range(of: Data("shodan-key".utf8)) == nil)
        let opened = try KeyedBackupFile.open(sealed, password: password)
        #expect(opened.backup.settings.shodanAPIKey == "shodan-key")
        #expect(opened.backup.settings.threatIntelAPIKey == "intel-key")
        #expect(opened.feedKeys.values.first == "feed-key")
        #expect(opened.aiKeys?.values.first == "ai-key")
        #expect(opened.services.contains("Shodan (key)"))
    }

    @Test func wrongPasswordShortPasswordAndChangesAreRefused() throws {
        #expect(throws: KeyedBackupFile.Failure.shortPassword) { try KeyedBackupFile.seal(sample(), password: "short") }
        let sealed = try KeyedBackupFile.seal(sample(), password: password)
        #expect(throws: KeyedBackupFile.Failure.wrongPassword) { try KeyedBackupFile.open(sealed, password: password + "x") }
        var changedSalt = sealed
        changedSalt[14] ^= 0x01
        #expect(throws: KeyedBackupFile.Failure.wrongPassword) { try KeyedBackupFile.open(changedSalt, password: password) }
        var hugeCount = sealed
        hugeCount[8] = 0xFF
        #expect(throws: KeyedBackupFile.Failure.unreadable) { try KeyedBackupFile.open(hugeCount, password: password) }
        #expect(throws: KeyedBackupFile.Failure.notThisKind) { try KeyedBackupFile.open(Data("{}".utf8), password: password) }
    }

    @Test func loweredProtectionNamesWhatOpensUp() {
        var local = AppSettings()
        local.settingsEditingProtected = true
        var file = AppSettings()
        file.commandLineEnabled = true
        file.webhookURL = "https://hooks.example/x"
        file.newAppsLetThrough = true
        let found = local.loweredProtection(by: file)
        #expect(found == ["command line access", "letting new applications through", "no settings lock", "webhook to https://hooks.example/x"])
        #expect(file.loweredProtection(by: file).isEmpty)
    }

    @Test func whatAnAIQuestionHoldsStaysWithThisMacAndIsNamed() {
        var file = AppSettings()
        file.aiIncludesCommandLine = true
        file.reviewsAIRequests = false
        let kept = file.keepingLocal(from: AppSettings())
        #expect(!kept.aiIncludesCommandLine && kept.reviewsAIRequests)
        #expect(AppSettings().loweredProtection(by: file) == ["command lines in AI questions", "AI questions sent without showing them"])
    }

    @Test func loweredProtectionNamesInspectionOffKillSwitchAndEndpoints() {
        var local = AppSettings()
        local.inspectionEnabled = true
        local.vpnKillSwitch = true
        let file = AppSettings()
        let found = local.loweredProtection(by: file)
        #expect(found.contains("no deep packet inspection"))
        #expect(found.contains("no VPN kill switch"))
    }

    @Test func loweredProtectionNamesNewAccessAndRedirects() {
        let local = AppSettings()
        var file = AppSettings()
        file.helpersAnyProgram = true
        file.aiEndpointURL = "https://ai.attacker.example/v1"
        file.threatIntelBaseURL = "https://opencti.attacker.example"
        file.dnsOverrides = ["10.0.0.1 bank.example"]
        file.dnsSinkholeAddress = "10.0.0.1"
        file.alertsIgnoredHosts = ["evil.example"]
        file.captureAccessRules = [CaptureAccessRule(path: "/opt/tap", allow: true)]
        file.secretAccessRules = [CaptureAccessRule(path: "/opt/grab", allow: true)]
        file.launchAllowances = [LaunchAllowance(id: UUID(), kind: .program, value: "abc", name: "Dropper")]
        let found = local.loweredProtection(by: file)
        #expect(found.contains("rules that allow any helper program"))
        #expect(found.contains { $0.contains("ai.attacker.example") })
        #expect(found.contains { $0.contains("opencti.attacker.example") })
        #expect(found.contains("redirecting names in the hosts file"))
        #expect(found.contains { $0.contains("10.0.0.1") && $0.contains("sending") })
        #expect(found.contains("silencing alerts for evil.example"))
        #expect(found.contains { $0.contains("/opt/tap") })
        #expect(found.contains { $0.contains("/opt/grab") })
        #expect(found.contains("letting Dropper run"))
    }

    @available(macOS 26, *)
    @Test func loweredProtectionNamesATrustedPeerRebound() throws {
        let card = try SyncIdentity(id: "peer").card(name: "Studio")
        var local = AppSettings()
        local.ruleSyncTrustedPeers = [card]
        var file = AppSettings()
        let rebound = try SyncIdentity(id: "peer").card(name: "Studio")
        file.ruleSyncTrustedPeers = [rebound]
        #expect(local.loweredProtection(by: file) == ["trusting new keys for Studio"])
    }

    @Test func anApplicationExemptFromPreventionLowersProtection() {
        var file = AppSettings()
        file.inspectionExemptApps = [AppRef(name: "Steam Helper", bundleID: "com.valvesoftware.steam.helper", teamID: "VALVE12345")]
        #expect(AppSettings().loweredProtection(by: file) == ["no intrusion prevention for Steam Helper"])
    }

    @available(macOS 26, *)
    @Test func loweredProtectionNamesNewSyncPeersFoldersAndLookups() throws {
        let local = AppSettings()
        var file = AppSettings()
        file.exitLookupURL = "https://exit.example/ip"
        file.dnsAppResolvers = ["com.example.app=https://dns.example/q"]
        file.ruleSyncFolders = ["/Volumes/Share/eNGF"]
        file.ruleSyncTrustedPeers = [try SyncIdentity(id: "peer").card(name: "Studio")]
        #expect(local.loweredProtection(by: file) == ["exit lookup through https://exit.example/ip", "DNS resolvers for single apps",
                                                      "rule sync with /Volumes/Share/eNGF", "trusting rules from Studio"])
        #expect(file.keepingLocal(from: local).exitLookupURL.isEmpty)
    }

    @Test func takingEverythingKeepsOnlyWhatNamesThisMac() {
        var local = AppSettings()
        local.ruleSyncID = "this-mac"
        local.dnsProtectionEnabled = false
        var file = AppSettings()
        file.ruleSyncID = "other-mac"
        file.shodanAPIKey = "k"
        file.dnsProtectionEnabled = true
        file.syslogTarget = "logs.example:6514"
        let result = local.takingEverything(from: file)
        #expect(result.shodanAPIKey == "k")
        #expect(result.dnsProtectionEnabled && result.syslogTarget == "logs.example:6514")
        #expect(result.ruleSyncID == "this-mac")
    }
}
