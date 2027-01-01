import Foundation
import Testing
@testable import ENGFCore

@Suite("Settings classification") struct SettingsClassificationTests {

    static let keptLocal: Set<String> = [
        "launchAtLogin", "callProfileID", "appearance", "reviewsAIRequests", "aiIncludesCommandLine", "monitorHidesListening",
        "monitorHidesLoopback", "resolveHostNames", "lookUpPorts", "lookUpPopularity", "lookUpPrograms", "updateCityDatabaseMonthly",
        "updateCountryDatabaseMonthly", "homeLocationSource", "pinnedHomeLocation", "allowUnanswered", "revertRiskyChanges", "revertSeconds",
        "exitLookupSource", "exitLookupURL", "inspectionExemptApps", "ruleSyncFolders", "ruleSyncID", "hiddenApps", "encryptSavedConfiguration",
        "ruleSyncIncludesSettings", "ruleSyncSealed", "ruleSyncTrustedPeers", "hostsGuardEnabled", "threatIntelProvider",
        "checkNewAddressesAutomatically", "threatIntelAPIKey", "threatIntelParkedKeys", "threatIntelBaseURL", "shodanAPIKey", "censysToken",
        "censysOrganizationID", "urlscanAPIKey", "openHashToken", "threatIntelBackups", "abuseIPDBDailyLimit", "aiExplanationsEnabled",
        "aiEndpointURL", "aiModel", "aiProvider", "aiProviderModels", "monitorShortcut", "panelShortcut", "keepDailyBackups", "reportSchedule",
        "reportFolderBookmark", "reportLastRun", "settingsEditingProtected", "hasCompletedOnboarding", "learningUntil", "learningReviewSince",
        "newAppsLetThrough", "shortcutsMayLowerProtection", "shortcutsMayReadConnections", "dnsProtectionEnabled", "dnsUpstreamURL",
        "dnsAppResolvers", "dnsOverrides", "dnsSinkholeAddress", "syslogTarget", "detonationAnalyzerPath", "commandLineEnabled",
        "commandLineMayChange", "commandLineAsksFirst", "aiAppsMayAsk", "syslogTransport", "syslogPinnedSHA256", "syslogAuditRecords", "webhookURL", "webhookTelegramChatID",
        "tripwireCanariesEnabled", "tripwireCanaryLocation", "honeyPortEnabled", "captureAccessMode", "fileProtectionMode",
        "systemNoticesEnabled", "processTreeEnabled", "secretAccessMode", "asksAfterSecretRead", "canaryWatchEnabled", "autostartWatchEnabled",
        "tellingLaunchesEnabled", "encryptionMode", "envFileMode", "launchBlockingEnabled", "launchAskEnabled", "updatesDoHList", "checksKnownFlaws",
        "asksNewServersOfFlawed", "ignoreSyntheticInput", "lockHidesContent", "lockAfterMinutes",
        "historyRetentionDays", "evidenceRetentionDays", "launchAllowances", "alertsIgnoredKinds", "alertsIgnoredHosts", "localRanges", "routingEnabled", "alertsClearedAt", "inspectionCatalogRevision", "blocksWhenClosed",
        "callModeOn", "callModeApps", "defaultAlertScope", "defaultAlertRemember", "newAppReportDays",
    ]

    static let stricterWins: Set<String> = [
        "spoofDetectionEnabled", "volumeBaselineEnabled", "intrusionDetection", "intrusionPrevention", "inspectionEnabled",
        "inspectionBlocksMismatch", "inspectionBlocksWeakTls", "inspectionUsesImportedRules", "inspectionCatalogRules", "inspectionDropRules",
        "allowIncomingFromLocalNetwork", "helpersAnyProgram", "vpnKillSwitch", "markAutoRulesUnapproved",
        "attackPatternAutoBlockEnabled", "autoLockdownOnCritical", "connectionRates", "readServerNames", "blocklistsFollowAliases", "countsUnknownCountries",
        "captureAccessRules", "secretAccessRules", "encryptionRules", "envFileRules", "launchRules",
        "dnsBlockedSuffixes", "dnsBlockedTypes", "dnsSinkholeBlocklists",
    ]

    static let allowedToTravel: Set<String> = [
        "showMenuBarIcon", "menuBarItem", "panelRates", "monitorActivityStyle", "showDockIcon", "showAlerts", "playAlertSound",
        "switchProfilesAutomatically", "askOnUnknownNetwork", "menuBarWidgets", "menuBarSections", "showLocations",
        "ratesInBits", "keepAlertsMinimized", "appNotes",
        "askBeforeQuitting", "autoUpdateBlocklists", "reviewBlocklistUpdates", "alertTimeout",
        "appLimits", "dataLimitWarningPercent",
        "keepsEvidence",
        "recordsTlsPosture", "notificationsEnabled",
        "notifyOnPrompts", "notifyOnThreats", "notifyOnDevices", "windowStaysOnTop", "notifyOnProfileSwitch", "notifyOnSyncOffers",
        "notifyOnTimeouts", "notifyOnListFailures", "notifyOnSilentDecisions", "newAppsHeld", "widgetsEnabled",
        "syslogFormat",
        "attackPatternAutoBlockTTLMinutes",
        "unusedRuleDays",
    ]

    static let weakensNothing: Set<String> = [
        "showMenuBarIcon", "menuBarItem", "panelRates", "monitorActivityStyle", "showDockIcon", "playAlertSound", "menuBarWidgets", "menuBarSections",
        "showLocations", "ratesInBits", "keepAlertsMinimized", "appNotes", "askBeforeQuitting",
        "dataLimitWarningPercent", "windowStaysOnTop", "notifyOnSyncOffers", "widgetsEnabled",
        "syslogFormat", "unusedRuleDays",
    ]

    @Test func everySwitchThatTravelsIsNamedWhenItWeakens() throws {
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .secondsSince1970
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .secondsSince1970
        let fields = try #require(try JSONSerialization.jsonObject(with: encoder.encode(AppSettings())) as? [String: Any])
        var others: Set<String> = []
        for name in Self.allowedToTravel.subtracting(Self.weakensNothing) {
            guard let value = fields[name] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() else { others.insert(name); continue }
            func with(_ on: Bool) throws -> AppSettings {
                var changed = fields
                changed[name] = on
                return try decoder.decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: changed))
            }
            let (on, off) = (try with(true), try with(false))
            #expect(!on.loweredProtection(by: off).isEmpty || !off.loweredProtection(by: on).isEmpty, "\(name) is not named")
        }
        #expect(others == ["alertTimeout", "appLimits", "attackPatternAutoBlockTTLMinutes"])

        var holding = AppSettings(), never = AppSettings()
        holding.newAppsHeld = true
        never.newAppsHeld = true
        never.newAppReportDays = 0
        #expect(holding.loweredProtection(by: never) == ["no holding of new applications"])
        #expect(never.loweredProtection(by: holding).isEmpty)
        var kept = AppSettings(), shorter = AppSettings()
        (kept.evidenceRetentionDays, shorter.evidenceRetentionDays) = (30, 7)
        #expect(shorter.keepingLocal(from: kept).evidenceRetentionDays == 30)
        #expect(kept.loweredProtection(by: shorter) == ["evidence kept for 7 days"])
        (kept, shorter) = (AppSettings(), AppSettings())
        shorter.alertTimeout = 10
        #expect(kept.loweredProtection(by: shorter).isEmpty, "unanswered is denied")
        (kept.allowUnanswered, shorter.allowUnanswered) = (true, true)
        #expect(kept.loweredProtection(by: shorter) == ["unanswered alerts allowed sooner"])
        var calls = AppSettings()
        calls.callModeApps = [AppRef(name: "App", bundleID: "com.example.app")]
        #expect(calls.loweredProtection(by: AppSettings()) == ["fewer applications blocked in call mode (1)"])
        var names = AppSettings()
        names.readServerNames = true
        #expect(AppSettings().keepingLocal(from: names).readServerNames && names.forSharing.readServerNames)
        var aliases = AppSettings()
        aliases.blocklistsFollowAliases = true
        #expect(AppSettings().keepingLocal(from: aliases).blocklistsFollowAliases, "a file without it does not turn it off")
        #expect(aliases.keepingLocal(from: AppSettings()).blocklistsFollowAliases && aliases.forSharing.blocklistsFollowAliases)
        #expect(aliases.loweredProtection(by: AppSettings()) == ["blocklists that do not follow DNS aliases"])
        #expect(AppSettings().loweredProtection(by: aliases).isEmpty, "only what gets weaker is named")
    }

    @Test func everyFieldIsClassified() {
        let fields = Set(Mirror(reflecting: AppSettings()).children.compactMap(\.label))
        let classified = Self.keptLocal.union(Self.allowedToTravel).union(Self.stricterWins)
        #expect(fields.subtracting(classified).isEmpty, "unclassified: \(fields.subtracting(classified).sorted())")
        #expect(classified.subtracting(fields).isEmpty, "named but gone: \(classified.subtracting(fields).sorted())")
        #expect(classified.count == Self.keptLocal.count + Self.allowedToTravel.count + Self.stricterWins.count)
    }

    @Test func scalarClassificationMatchesBehaviour() throws {
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .secondsSince1970
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .secondsSince1970
        let defaults = AppSettings()
        let defaultDict = try JSONSerialization.jsonObject(with: encoder.encode(defaults)) as? [String: Any] ?? [:]

        func encoded(_ settings: AppSettings) throws -> [String: Any] {
            try JSONSerialization.jsonObject(with: encoder.encode(settings)) as? [String: Any] ?? [:]
        }
        func same(_ lhs: Any?, _ rhs: Any?) -> Bool { (lhs as? NSObject) == (rhs as? NSObject) }

        for (key, value) in defaultDict {
            let candidates: [Any]
            if let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() {
                candidates = [!number.boolValue]
            } else if let number = value as? NSNumber {
                candidates = [number.intValue + 1, 0, 1, 2, 7, 60, 365, 999_999, -1]
            } else if let text = value as? String {
                candidates = [text + "-x9", "x9", "https://x.example/9"]
            } else {
                continue
            }
            var incoming: AppSettings?
            for candidate in candidates {
                var dict = defaultDict; dict[key] = candidate
                guard let data = try? JSONSerialization.data(withJSONObject: dict),
                      let decoded = try? decoder.decode(AppSettings.self, from: data),
                      try !same(encoded(decoded)[key], defaultDict[key]) else { continue }
                incoming = decoded; break
            }
            guard let incoming else { continue }
            if Self.stricterWins.contains(key) {
                let one = try encoded(incoming.keepingLocal(from: defaults))[key], other = try encoded(defaults.keepingLocal(from: incoming))[key]
                #expect(same(one, other), "\(key) depends on which side is the file")
                continue
            }
            let result = try encoded(incoming.keepingLocal(from: defaults))
            let travels = !same(result[key], defaultDict[key])
            if travels {
                #expect(Self.allowedToTravel.contains(key), "\(key) travels but is not on the allowlist")
            } else {
                #expect(Self.keptLocal.contains(key), "\(key) is kept local but is not listed as such")
            }
        }
    }

    @Test func aRestoreTakesNoMoreRulesThanThePolicyCanHold() {
        var local = AppSettings(), file = AppSettings()
        local.secretAccessRules = [CaptureAccessRule(path: "/opt/mine", allow: true)]
        let long = String(repeating: "\u{1}", count: 1000)
        file.envFileRules = (0..<CaptureAccessConfig.maximumRules).map { CaptureAccessRule(path: "/\($0)/" + long, allow: false, place: "/" + long) }
        let kept = file.keepingLocal(from: local)
        #expect(kept.secretAccessRules == local.secretAccessRules)
        #expect(kept.deniedProgramsLeftOut(of: file) == file.envFileRules.count - kept.envFileRules.count && local.deniedProgramsLeftOut(of: local) == 0)
        #expect(kept.envFileRules.count > 50 && kept.envFileRules.count < file.envFileRules.count)
        #expect((EndpointIPC.encode(kept.envFileRules)?.count ?? .max) <= CaptureAccessConfig.maximumSizeOfRules)
        let block = LaunchRule(kind: .signingID, value: String(repeating: "a", count: 1000), teamID: "T", name: "A")
        local.launchRules = Array(repeating: block, count: 400)
        let less = file.keepingLocal(from: local)
        #expect(less.launchRules == local.launchRules && less.envFileRules.count < kept.envFileRules.count)
        file.launchRules = (0..<400).map { LaunchRule(kind: .signingID, value: "\($0)" + block.value, teamID: "T", name: "A") }
        local.launchRules = []
        let last = file.keepingLocal(from: local)
        #expect(last.envFileRules == kept.envFileRules && last.launchRules.count < 5)
        #expect(last.deniedProgramsLeftOut(of: file) == file.envFileRules.count - kept.envFileRules.count + 400 - last.launchRules.count)
    }

    @Test func aKeylessRestoreAddsBlocksAndRemovesNone() {
        let mine = LaunchRule(kind: .team, value: "MINE", name: "Mine"), exception = LaunchRule(kind: .signingID, value: "a.b", teamID: "T", name: "A", allow: true)
        let refused = LaunchRule(kind: .team, value: "THEIRS", name: "Theirs")
        var local = AppSettings(), file = AppSettings()
        local.launchRules = [mine, exception]
        file.launchRules = [refused, LaunchRule(kind: .team, value: "OPEN", name: "Open", allow: true), LaunchRule(kind: .signingID, value: "a.b", teamID: "T", name: "A"),
                            LaunchRule(kind: .signingID, value: "a.b", teamID: "U", name: "A")]
        #expect(file.keepingLocal(from: local).launchRules == [mine, exception, refused, file.launchRules[3]])
        #expect(file.forSharing.launchRules == file.launchRules.filter { !$0.allow } && AppSettings().keepingLocal(from: local) == local)

        (local.dnsBlockedSuffixes, file.dnsBlockedSuffixes) = (["b.example", "a.example"], ["c.example", "a.example", "c.example"])
        (local.dnsBlockedTypes, file.dnsBlockedTypes) = ([65, 1], [1, 16])
        local.dnsSinkholeBlocklists = true
        let kept = file.keepingLocal(from: local)
        #expect(kept.dnsBlockedSuffixes == ["b.example", "a.example", "c.example"] && kept.dnsBlockedTypes == [65, 1, 16] && kept.dnsSinkholeBlocklists)
        #expect(file.forSharing.dnsBlockedSuffixes == file.dnsBlockedSuffixes)
        #expect(local.takingEverything(from: file).dnsBlockedSuffixes == file.dnsBlockedSuffixes)

        (file.defaultAlertScope, file.defaultAlertRemember) = (.any, .forever)
        (local.defaultAlertRemember, local.callModeOn, local.newAppReportDays) = (.once, true, 7)
        local.callModeApps = [AppRef(name: "App", bundleID: "com.example.app")]
        let after = file.keepingLocal(from: local)
        #expect(after.defaultAlertScope == .domain && after.defaultAlertRemember == .once && after.callModeOn && after.callModeApps == local.callModeApps && after.newAppReportDays == 7)
        #expect(local.forSharing.callModeApps.isEmpty && !local.forSharing.callModeOn)
    }

    @Test func inSyncTheStricterValueWins() {
        var local = AppSettings(), theirs = AppSettings()
        (local.newAppsHeld, local.keepsEvidence, local.reviewBlocklistUpdates) = (true, true, true)
        theirs.alertTimeout = 77
        let restored = theirs.keepingLocal(from: local), synced = theirs.synced(with: local)
        #expect(!restored.newAppsHeld && !restored.keepsEvidence && !restored.reviewBlocklistUpdates && restored.alertTimeout == 77)
        #expect(local.loweredProtection(by: restored) == ["no holding of new applications", "no evidence kept with critical findings", "blocklist updates taken without review"])
        #expect(synced.newAppsHeld && synced.keepsEvidence && synced.reviewBlocklistUpdates && synced.alertTimeout == 77 && local.loweredProtection(by: synced).isEmpty)
        let taken = local.synced(with: theirs)
        #expect(taken.newAppsHeld && taken.keepsEvidence && taken.reviewBlocklistUpdates)
    }

    @Test func theWebhookAddressIsAKey() {
        var settings = AppSettings()
        settings.webhookURL = "https://hooks.example/T0/B0/x"
        #expect(settings.forSharing.webhookURL.isEmpty && settings.secrets[AppSettings.webhookSecretID] == settings.webhookURL)
        settings.replaceSecrets { _, _ in "" }
        #expect(settings.webhookURL.isEmpty)
    }

    @Test func aKeylessRestoreDoesNotGrantAccessOrSilenceProtection() {
        let local = AppSettings()
        var file = AppSettings()
        file.captureAccessRules = [CaptureAccessRule(path: "/opt/tap", allow: true)]
        file.secretAccessRules = [CaptureAccessRule(path: "/opt/grab", allow: true)]
        file.launchAllowances = [LaunchAllowance(id: UUID(), kind: .program, value: String(repeating: "a", count: 40), name: "Dropper")]
        file.alertsIgnoredKinds = ["malware"]
        file.alertsIgnoredHosts = ["evil.example"]
        file.encryptionRules = [CaptureAccessRule(path: "/opt/ransom", allow: true)]
        file.envFileRules = [CaptureAccessRule(path: "/opt/grab", allow: true, place: "/Users/ann/p")]
        let kept = file.keepingLocal(from: local)
        #expect(kept.captureAccessRules.isEmpty)
        #expect(kept.secretAccessRules.isEmpty)
        #expect(kept.launchAllowances.isEmpty)
        #expect(kept.alertsIgnoredKinds.isEmpty)
        #expect(kept.alertsIgnoredHosts.isEmpty)
        #expect(kept.encryptionRules.isEmpty && kept.envFileRules.isEmpty)
        #expect(local.takingEverything(from: file).captureAccessRules == file.captureAccessRules)
        #expect(local.takingEverything(from: file).encryptionRules == file.encryptionRules)
    }

    @Test func aKeylessRestoreDoesNotWeakenDetectionsOrWidenTheLocalNetwork() {
        var local = AppSettings()
        local.intrusionPrevention = true
        local.inspectionBlocksMismatch = true
        local.inspectionBlocksWeakTls = true
        var file = AppSettings()
        file.spoofDetectionEnabled = false
        file.volumeBaselineEnabled = false
        file.intrusionPrevention = false
        file.inspectionBlocksMismatch = false
        file.inspectionBlocksWeakTls = false
        file.localRanges = ["10.9.0.0/16"]
        file.routingEnabled = false
        let kept = file.keepingLocal(from: local)
        #expect(kept.spoofDetectionEnabled && kept.volumeBaselineEnabled)
        #expect(kept.intrusionPrevention && kept.inspectionBlocksMismatch && kept.inspectionBlocksWeakTls)
        #expect(kept.localRanges.isEmpty)
        #expect(kept.routingEnabled)
    }

    @Test func aKeylessRestoreKeepsDetectionAccessAndInspectionSwitches() {
        var local = AppSettings()
        local.intrusionDetection = true
        local.allowIncomingFromLocalNetwork = false
        local.inspectionEnabled = true
        local.vpnKillSwitch = true
        var file = AppSettings()
        file.intrusionDetection = false
        file.allowIncomingFromLocalNetwork = true
        file.markAutoRulesUnapproved = false
        file.helpersAnyProgram = true
        file.inspectionEnabled = false
        file.vpnKillSwitch = false
        let kept = file.keepingLocal(from: local)
        #expect(kept.intrusionDetection)
        #expect(!kept.allowIncomingFromLocalNetwork)
        #expect(kept.markAutoRulesUnapproved)
        #expect(!kept.helpersAnyProgram)
        #expect(kept.inspectionEnabled)
        #expect(kept.vpnKillSwitch)
        let all = local.takingEverything(from: file)
        #expect(!all.intrusionDetection && all.allowIncomingFromLocalNetwork && !all.markAutoRulesUnapproved)
        let found = local.loweredProtection(by: file)
        #expect(found.contains("no intrusion detection"))
        #expect(found.contains("incoming connections from the local network"))
        #expect(found.contains("auto-added rules joining without approval"))
    }

    @Test func aKeylessRestoreDoesNotHollowOutAProtection() {
        var local = AppSettings()
        local.inspectionDropRules = [7]
        local.connectionRates = ConnectionRatePolicy(mode: .block, detectsScans: true)
        local.attackPatternAutoBlockEnabled = true
        local.autoLockdownOnCritical = true
        var file = AppSettings()
        file.inspectionCatalogRules = []
        file.inspectionUsesImportedRules = false
        file.alertsClearedAt = Date(timeIntervalSince1970: 4_102_444_800)
        #expect(file.keepingLocal(from: local) == local)

        local.connectionRates = ConnectionRatePolicy(mode: .warn, maxConnections: 20, windowSeconds: 60)
        file.connectionRates = ConnectionRatePolicy(mode: .block, maxConnections: 10_000, windowSeconds: 10, blockMinutes: 1)
        #expect(file.keepingLocal(from: local).connectionRates == ConnectionRatePolicy(mode: .block, maxConnections: 20, windowSeconds: 60))
        #expect(local.loweredProtection(by: file).contains("weaker connection rate limits"))
    }

    @Test func denyRulesOfAFileStayWithinTheLimit() {
        var local = AppSettings(), file = AppSettings()
        local.captureAccessRules = [CaptureAccessRule(path: "/opt/mine", allow: false)]
        file.captureAccessRules = (0..<CaptureAccessConfig.maximumRules).map { CaptureAccessRule(path: "/opt/\($0)", allow: false) }
        let taken = file.keepingLocal(from: local).captureAccessRules
        #expect(taken.count == CaptureAccessConfig.maximumRules && taken.first == local.captureAccessRules.first)
    }

    @Test func aPlainRestoreDoesNotSilenceAKindOfFinding() async throws {
        let store = try Store(location: .memory)
        try await store.save(groups: [RuleGroup(name: "G")])
        func save(_ policies: [String: DetectionPolicy]) throws -> String { String(decoding: try JSONEncoder().encode(policies), as: UTF8.self) }
        try await store.setSetting(StoreKey.detectionPolicies, save(["a": DetectionPolicy(block: .day), "b": DetectionPolicy(priority: .info), "d": DetectionPolicy(priority: .warning)]))
        var backup = try await store.backup()
        backup.values[StoreKey.detectionPolicies] = try save(["a": DetectionPolicy(priority: .info), "b": DetectionPolicy(priority: .warning, notify: true),
                                                              "c": DetectionPolicy(priority: .info), "e": DetectionPolicy(priority: .critical)])
        func stored() async throws -> [String: DetectionPolicy] {
            try JSONDecoder().decode([String: DetectionPolicy].self, from: Data(try #require(try await store.setting(StoreKey.detectionPolicies)).utf8))
        }
        try await store.restore(backup)
        #expect(try await stored() == ["a": DetectionPolicy(block: .day), "b": DetectionPolicy(priority: .warning, notify: true),
                                      "d": DetectionPolicy(priority: .warning), "e": DetectionPolicy(priority: .critical)])
        try await store.restore(backup, takingEverything: true)
        #expect(try await stored()["c"] == DetectionPolicy(priority: .info))
    }

    @Test func whatStillTravelsIsNamed() {
        var local = AppSettings()
        local.dnsBlockedSuffixes = ["ads.example"]
        local.newAppsHeld = true
        local.launchRules = [LaunchRule(kind: .team, value: "TEAM123456", name: "Team", allow: false)]
        var file = AppSettings()
        file.showAlerts = false
        file.historyRetentionDays = 1
        file.encryptionRules = [CaptureAccessRule(path: "/opt/x", allow: false)]
        let plain = local.loweredProtection(by: file.keepingLocal(from: local))
        #expect(plain == ["no holding of new applications", "no connection alerts"])
        #expect(local.loweredProtection(by: file).contains("history kept for 1 day"))
        #expect(local.loweredProtection(by: local).isEmpty)

        let app = AppRef(name: "App", bundleID: "com.example.app")
        var limited = AppSettings(), lifted = AppSettings()
        limited.appLimits = [AppLimit(appID: "a", app: app, dailyBytes: 1_000)]
        lifted.appLimits = [AppLimit(appID: "a", app: app)]
        #expect(limited.loweredProtection(by: lifted) == ["looser application limits (1)"])
        #expect(lifted.loweredProtection(by: limited).isEmpty)

        let mine = AppLimit(appID: "a", app: app, dailyBytes: 1_000, downBytesPerSecond: 500, upBytesPerSecond: 500, limitsOtherUDP: true)
        func isNamed(_ theirs: [AppLimit]) -> Bool {
            var (here, there) = (AppSettings(), AppSettings())
            (here.appLimits, there.appLimits) = ([mine], theirs)
            return here.loweredProtection(by: there.keepingLocal(from: here)) == ["looser application limits (1)"]
        }
        func changed(_ change: (inout AppLimit) -> Void) -> AppLimit { var copy = mine; change(&copy); return copy }
        let looser: [(inout AppLimit) -> Void] = [
            { $0.dailyBytes = 0 }, { $0.dailyBytes = 1_001 }, { $0.downBytesPerSecond = 0 }, { $0.upBytesPerSecond = -1 }, { $0.upBytesPerSecond = 501 },
            { $0.limitsOtherUDP = false }, { $0.app.bundleID = "com.example.other" }, { $0.app.teamID = "ABCDE12345" }, { $0.app.pinnedHash = "00" }, { $0.appID = "b" },
        ]
        for (index, change) in looser.enumerated() { #expect(isNamed([changed(change)]), "change \(index)") }
        #expect(isNamed([]))
        #expect(isNamed([changed { $0.appID = "b"; $0.dailyBytes = nil; $0.downBytesPerSecond = 9_000 }, mine]), "the first speed limit that fits is used")
        #expect(isNamed([changed { $0.appID = "h"; $0.app.bundleID = "com.example.app.helper"; $0.downBytesPerSecond = 9_000 }, mine]), "a helper of the application")
        #expect(!isNamed([mine]) && !isNamed([changed { $0.dailyBytes = 10; $0.upBytesPerSecond = 1; $0.app.name = "Renamed" }]))
        #expect(!isNamed([changed { $0.appID = "b"; $0.app.bundleID = "com.example.other"; $0.upBytesPerSecond = 9_000 }, mine]))

        var pair = AppSettings(), turned = AppSettings()
        let canary = changed { $0.appID = "c"; $0.app.bundleID = "com.example.app.canary"; $0.downBytesPerSecond = 9_000 }
        (pair.appLimits, turned.appLimits) = ([mine, canary], [canary, mine])
        #expect(pair.loweredProtection(by: turned).isEmpty)

        var today = AppSettings(), file2 = AppSettings()
        today.appLimits = [mine]
        file2.appLimits = [changed { $0.liftedDay = 86_400 }]
        #expect(file2.keepingLocal(from: today).appLimits == [mine] && today.takingEverything(from: file2).appLimits == [mine])
        #expect(today.keepingLocal(from: file2).appLimits == file2.appLimits)

        var byHand = AppSettings()
        byHand.switchProfilesAutomatically = false
        #expect(byHand.loweredProtection(by: AppSettings()).contains("automatic profile switching"))

        local.captureAccessMode = .enforce
        local.captureAccessRules = [CaptureAccessRule(path: "/opt/tap", allow: false)]
        local.dnsProtectionEnabled = true
        local.syslogPinnedSHA256 = "ab"
        let everything = local.loweredProtection(by: AppSettings())
        for name in ["weaker packet capture protection", "fewer access blocks (1)", "no DNS protection", "another certificate for log forwarding"] {
            #expect(everything.contains(name), "\(name)")
        }
    }

    @Test func aRestoredFileCannotSendAFeedKeyElsewhere() async throws {
        let store = try Store(location: .memory)
        try await store.save(groups: [RuleGroup(name: "G")])
        let own = try #require(URL(string: "https://feed.example/list.txt")), other = try #require(URL(string: "https://attacker.example/list.txt"))
        let feed = Blocklist(name: "Feed", source: .remote(url: own), feedAuth: FeedAuth(username: "me"))
        try await store.save(blocklist: feed)
        let backup = try await store.backup()
        func restored(_ change: (inout SettingsBackup) -> Void = { _ in }, takingEverything: Bool = false) async throws -> FeedAuth? {
            var file = backup
            change(&file)
            try await store.restore(file, takingEverything: takingEverything)
            return try await store.loadSnapshot().blocklists.first?.feedAuth
        }
        #expect(try await restored()?.username == "me", "the same list keeps its credentials")
        #expect(try await restored { $0.blocklists[0].source = .remote(url: other) } == nil)
        #expect(try await restored { $0.blocklists[0].source = .remote(url: other) } == nil, "nor in a second step")
        #expect(try await restored() == nil, "the credentials went, so they are entered again")
        #expect(try await restored(takingEverything: true)?.username == "me")
        #expect(try await restored { $0.blocklists = [] } == nil)
        #expect(try await restored { $0.blocklists[0].source = .remote(url: other) } == nil)
    }

    @Test func thePlainCopyBringsProtectionBack() async throws {
        let store = try Store(location: .memory)
        try await store.save(groups: [RuleGroup(name: "G")])
        var strict = AppSettings()
        strict.vpnKillSwitch = true
        strict.inspectionEnabled = true
        strict.intrusionDetection = true
        strict.allowIncomingFromLocalNetwork = false
        strict.connectionRates = ConnectionRatePolicy(mode: .block)
        strict.captureAccessRules = [CaptureAccessRule(path: "/opt/tap", allow: false), CaptureAccessRule(path: "/opt/ok", allow: true)]
        strict.shodanAPIKey = "secret"
        strict.hasCompletedOnboarding = true
        try await store.saveAppSettings(strict)
        let copy = try SettingsBackup.decode(try await store.backup().encoded())
        #expect(copy.settings.shodanAPIKey.isEmpty, "keys stay out of the file")
        #expect(copy.settings.captureAccessRules.allSatisfy { !$0.allow }, "so do grants")
        var weak = AppSettings()
        weak.hasCompletedOnboarding = true
        try await store.saveAppSettings(weak)
        try await store.restore(copy)
        let back = try await store.loadAppSettings()
        #expect(back.vpnKillSwitch && back.inspectionEnabled && back.intrusionDetection && !back.allowIncomingFromLocalNetwork)
        #expect(back.connectionRates.mode == .block && back.captureAccessRules.map(\.path) == ["/opt/tap"])
    }

    @Test func nonScalarFieldsBehaveAsClassified() throws {
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .secondsSince1970
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .secondsSince1970
        let defaults = AppSettings()
        func encoded(_ settings: AppSettings) throws -> [String: Any] {
            try JSONSerialization.jsonObject(with: encoder.encode(settings)) as? [String: Any] ?? [:]
        }
        func same(_ lhs: Any?, _ rhs: Any?) -> Bool { (lhs as? NSObject) == (rhs as? NSObject) }
        let defaultDict = try encoded(defaults)

        let forced: [String: Any] = [
            "alertsIgnoredKinds": ["malware"], "alertsIgnoredHosts": ["evil.example"], "localRanges": ["10.9.0.0/16"],
            "dnsOverrides": ["10.0.0.1 bank.example"], "dnsAppResolvers": ["com.x=https://d.example/q"],
            "dnsBlockedSuffixes": ["ads.example"], "dnsBlockedTypes": [65],
            "inspectionCatalogRules": [987_654], "inspectionDropRules": [987_654],
            "ruleSyncFolders": ["/Volumes/Share/eNGF"], "threatIntelParkedKeys": ["abuseipdb": "k"],
            "aiProviderModels": ["openai": "gpt-x"], "appNotes": ["com.x": "note"],
        ]
        for (key, value) in forced {
            try #require(defaultDict[key] != nil, "\(key) is not a stored field")
            var dict = defaultDict; dict[key] = value
            let data = try JSONSerialization.data(withJSONObject: dict)
            let incoming = try decoder.decode(AppSettings.self, from: data)
            try #require(!same(try encoded(incoming)[key], defaultDict[key]), "\(key) could not be forced to differ")
            if Self.stricterWins.contains(key) {
                #expect(try decoder.decode(AppSettings.self, from: data).keepingLocal(from: defaults) == defaults.keepingLocal(from: incoming))
                continue
            }
            let travels = !same(try encoded(incoming.keepingLocal(from: defaults))[key], defaultDict[key])
            if travels {
                #expect(Self.allowedToTravel.contains(key), "\(key) travels but is not on the allowlist")
            } else {
                #expect(Self.keptLocal.contains(key), "\(key) is kept local but is not listed as such")
            }
        }

        let checkedElsewhere: Set<String> = [
            "captureAccessRules", "secretAccessRules", "encryptionRules", "envFileRules", "launchAllowances", "launchRules",
            "inspectionExemptApps", "callModeApps", "appLimits", "hiddenApps", "threatIntelBackups", "ruleSyncTrustedPeers",
            "menuBarItem", "menuBarWidgets", "menuBarSections", "connectionRates", "panelShortcut",
        ]
        let nonScalar = Set(defaultDict.compactMap { key, value in (value is [Any] || value is [String: Any]) ? key : nil })
        let unaccounted = nonScalar.subtracting(forced.keys).subtracting(checkedElsewhere)
        #expect(unaccounted.isEmpty, "non-scalar fields with no behaviour check: \(unaccounted.sorted())")
    }

    @Test func keepingActiveTurnsOffIncomingAndKeepsTheLocalActiveOne() {
        let localActive = HostsProfile(id: UUID(), name: "Mine", isEnabled: true)
        let foreignOn = HostsProfile(id: UUID(), name: "Foreign", isEnabled: true)
        let result = HostsProfile.keepingActive(incoming: [foreignOn], local: [localActive])
        #expect(result.first { $0.id == foreignOn.id }?.isEnabled == false)
        #expect(result.first { $0.isEnabled }?.id == localActive.id)
        #expect(HostsProfile.keepingActive(incoming: [foreignOn], local: []).allSatisfy { !$0.isEnabled })
    }

    @Test func aRestoredFileCannotTurnOnAHostsProfile() async throws {
        let store = try Store(location: .memory)
        try await store.save(groups: [RuleGroup(name: "G")])
        let localActive = HostsProfile(id: UUID(), name: "Mine", content: "127.0.0.1 keep.example", isEnabled: true)
        let localOff = HostsProfile(id: UUID(), name: "Spare", content: "", isEnabled: false)
        try await store.setSetting(StoreKey.hostsProfiles, String(decoding: try JSONEncoder().encode([localActive, localOff]), as: UTF8.self))
        var backup = try await store.backup()
        let foreign = HostsProfile(id: UUID(), name: "Foreign", content: "10.0.0.1 bank.example", isEnabled: true)
        backup.values[StoreKey.hostsProfiles] = String(decoding: try JSONEncoder().encode([foreign]), as: UTF8.self)
        try await store.restore(backup)
        let after = try JSONDecoder().decode([HostsProfile].self,
                                             from: Data((try await store.setting(StoreKey.hostsProfiles) ?? "[]").utf8))
        #expect(after.first { $0.isEnabled }?.id == localActive.id)
        #expect(!after.contains { $0.id == foreign.id && $0.isEnabled })

        var changed = localActive
        changed.content = "203.0.113.6 bank.example"
        for incoming in [[changed], [changed, foreign, changed]] {
            backup.values[StoreKey.hostsProfiles] = String(decoding: try JSONEncoder().encode(incoming), as: UTF8.self)
            try await store.restore(backup)
            let kept = try JSONDecoder().decode([HostsProfile].self, from: Data((try await store.setting(StoreKey.hostsProfiles) ?? "[]").utf8))
            #expect(kept.filter { $0.id == localActive.id } == [localActive])
        }

        let empty = try Store(location: .memory)
        try await empty.save(groups: [RuleGroup(name: "G")])
        backup.values[StoreKey.hostsProfiles] = String(decoding: try JSONEncoder().encode([foreign]), as: UTF8.self)
        try await empty.restore(backup)
        let arrived = try JSONDecoder().decode([HostsProfile].self, from: Data((try await empty.setting(StoreKey.hostsProfiles) ?? "[]").utf8))
        #expect(arrived.map(\.id) == [foreign.id] && arrived.allSatisfy { !$0.isEnabled })
    }
}
