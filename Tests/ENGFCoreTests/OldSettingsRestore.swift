import Foundation
@testable import ENGFCore

extension AppSettings {
    func oldKeepingLocal(from local: AppSettings) -> AppSettings {
        var result = self
        func keep<Value>(_ path: WritableKeyPath<AppSettings, Value>) { result[keyPath: path] = local[keyPath: path] }
        keep(\.threatIntelProvider); keep(\.checkNewAddressesAutomatically); keep(\.threatIntelAPIKey); keep(\.threatIntelParkedKeys); keep(\.threatIntelBaseURL)
        keep(\.shodanAPIKey); keep(\.censysToken); keep(\.censysOrganizationID); keep(\.urlscanAPIKey); keep(\.openHashToken); keep(\.lookUpPrograms); keep(\.threatIntelBackups); keep(\.abuseIPDBDailyLimit)
        keep(\.aiExplanationsEnabled); keep(\.aiEndpointURL); keep(\.aiModel); keep(\.aiProvider); keep(\.aiProviderModels); keep(\.aiIncludesCommandLine); keep(\.reviewsAIRequests)
        keep(\.resolveHostNames); keep(\.monitorHidesListening); keep(\.monitorHidesLoopback); keep(\.lookUpPorts); keep(\.lookUpPopularity); keep(\.updateCityDatabaseMonthly); keep(\.updateCountryDatabaseMonthly); keep(\.updatesDoHList); keep(\.checksKnownFlaws); keep(\.asksNewServersOfFlawed)
        keep(\.dnsProtectionEnabled); keep(\.dnsUpstreamURL); keep(\.dnsAppResolvers); keep(\.dnsOverrides); keep(\.dnsSinkholeAddress); keep(\.exitLookupSource); keep(\.exitLookupURL); keep(\.syslogTarget); keep(\.syslogTransport); keep(\.syslogPinnedSHA256); keep(\.syslogAuditRecords); keep(\.webhookURL); keep(\.webhookTelegramChatID)
        keep(\.ruleSyncFolders); keep(\.ruleSyncID); keep(\.ruleSyncIncludesSettings); keep(\.ruleSyncSealed); keep(\.ruleSyncTrustedPeers); keep(\.hostsGuardEnabled)
        keep(\.settingsEditingProtected); keep(\.shortcutsMayLowerProtection); keep(\.shortcutsMayReadConnections)
        keep(\.commandLineEnabled); keep(\.commandLineMayChange); keep(\.commandLineAsksFirst); keep(\.aiAppsMayAsk); keep(\.ignoreSyntheticInput); keep(\.lockHidesContent); keep(\.lockAfterMinutes); keep(\.allowUnanswered); keep(\.inspectionExemptApps); keep(\.detonationAnalyzerPath); keep(\.tripwireCanariesEnabled)
        keep(\.tripwireCanaryLocation); keep(\.honeyPortEnabled); keep(\.launchAtLogin); keep(\.appearance); keep(\.keepDailyBackups); keep(\.reportSchedule); keep(\.reportFolderBookmark); keep(\.reportLastRun); keep(\.encryptSavedConfiguration); keep(\.revertRiskyChanges); keep(\.revertSeconds); keep(\.hiddenApps); keep(\.monitorShortcut); keep(\.panelShortcut)
        keep(\.homeLocationSource); keep(\.pinnedHomeLocation); keep(\.hasCompletedOnboarding); keep(\.learningUntil)
        keep(\.learningReviewSince); keep(\.callProfileID); keep(\.newAppsLetThrough)
        keep(\.captureAccessMode); keep(\.fileProtectionMode); keep(\.systemNoticesEnabled)
        keep(\.processTreeEnabled); keep(\.secretAccessMode); keep(\.asksAfterSecretRead); keep(\.canaryWatchEnabled); keep(\.autostartWatchEnabled); keep(\.tellingLaunchesEnabled); keep(\.encryptionMode); keep(\.envFileMode)
        keep(\.launchBlockingEnabled); keep(\.launchAskEnabled)
        keep(\.captureAccessRules); keep(\.secretAccessRules); keep(\.launchAllowances); keep(\.encryptionRules); keep(\.envFileRules)
        keep(\.blocksWhenClosed)
        keep(\.alertsIgnoredKinds); keep(\.alertsIgnoredHosts); keep(\.inspectionCatalogRevision)
        keep(\.localRanges); keep(\.routingEnabled); keep(\.alertsClearedAt)
        keep(\.historyRetentionDays); keep(\.evidenceRetentionDays)
        result.appLimits = AppLimit.keepingLiftedDays(appLimits, from: local.appLimits)
        result.takeStricterProtection(of: self, and: local)
        return result
    }

    var oldForSharing: AppSettings {
        var result = oldKeepingLocal(from: AppSettings())
        for (path, _) in Self.protectionSwitches { result[keyPath: path] = self[keyPath: path] }
        result.connectionRates = connectionRates
        result.inspectionCatalogRules = inspectionCatalogRules
        result.inspectionDropRules = inspectionDropRules
        for path in Self.accessRules { result[keyPath: path] = self[keyPath: path].filter { !$0.allow } }
        return result
    }

    private static var protectionSwitches: [(WritableKeyPath<AppSettings, Bool>, Bool)] {
        [(\.spoofDetectionEnabled, true), (\.volumeBaselineEnabled, true), (\.intrusionDetection, true), (\.intrusionPrevention, true),
         (\.inspectionEnabled, true), (\.inspectionUsesImportedRules, true), (\.inspectionBlocksMismatch, true), (\.inspectionBlocksWeakTls, true),
         (\.allowIncomingFromLocalNetwork, false), (\.helpersAnyProgram, false), (\.vpnKillSwitch, true), (\.markAutoRulesUnapproved, true),
         (\.attackPatternAutoBlockEnabled, true), (\.autoLockdownOnCritical, true),
         (\.readServerNames, true), (\.blocklistsFollowAliases, true), (\.countsUnknownCountries, true)]
    }

    private static var accessRules: [WritableKeyPath<AppSettings, [CaptureAccessRule]>] { [\.captureAccessRules, \.secretAccessRules, \.encryptionRules, \.envFileRules] }

    private mutating func takeStricterProtection(of file: AppSettings, and local: AppSettings) {
        for (path, protects) in Self.protectionSwitches {
            self[keyPath: path] = file[keyPath: path] == protects || local[keyPath: path] == protects ? protects : !protects
        }
        inspectionCatalogRules = local.inspectionCatalogRules.union(file.inspectionCatalogRules)
        inspectionDropRules = local.inspectionDropRules.union(file.inspectionDropRules)
        connectionRates = local.connectionRates.mode == .off ? file.connectionRates : local.connectionRates
        if file.connectionRates.mode.strictness > connectionRates.mode.strictness { connectionRates.mode = file.connectionRates.mode }
        connectionRates.detectsScans = file.connectionRates.detectsScans || local.connectionRates.detectsScans
        func size(_ rule: some Encodable) -> Int { (EndpointIPC.encode(rule)?.count ?? 0) + 1 }
        var room = CaptureAccessConfig.maximumSizeOfRules - Self.accessRules.flatMap { local[keyPath: $0] }.map(size).reduce(0, +)
            - launchRules.map(size).reduce(0, +) - local.launchAllowances.map(size).reduce(0, +)
        for path in Self.accessRules {
            let mine = local[keyPath: path]
            let added = file[keyPath: path].filter { rule in !rule.allow && !mine.contains { $0.namesSameProgram(as: rule) } }
            self[keyPath: path] = mine + added.prefix(max(0, CaptureAccessConfig.maximumRules - mine.count)).filter { rule in
                guard size(rule) <= room else { return false }
                room -= size(rule)
                return true
            }
        }
    }

    func oldTakingEverything(from file: AppSettings) -> AppSettings {
        var result = file
        func keep<Value>(_ path: WritableKeyPath<AppSettings, Value>) { result[keyPath: path] = self[keyPath: path] }
        keep(\.ruleSyncID); keep(\.reportFolderBookmark); keep(\.reportLastRun); keep(\.learningUntil); keep(\.learningReviewSince)
        keep(\.callProfileID)
        result.appLimits = AppLimit.keepingLiftedDays(file.appLimits, from: appLimits)
        return result
    }
}
