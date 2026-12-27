import Foundation

public struct SettingsBackup: Codable, Sendable {
    public static let currentVersion = 1
    public static let maxBytes = 256 * 1024 * 1024
    public static let keys = [
        StoreKey.activeProfileID, StoreKey.ruleSeparators, StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder, StoreKey.separatorPlaces,
        StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules, StoreKey.hostsProfiles, StoreKey.customAlertRules,
        StoreKey.detectionPolicies, StoreKey.logFilters, StoreKey.appleServicesOffered, StoreKey.trackerListOffered,
        StoreKey.ruleSubscriptions,
    ]

    public var version: Int
    public var createdAt: Date
    public var groups: [RuleGroup]
    public var rules: [Rule]
    public var appGroups: [AppGroup]
    public var profiles: [Profile]
    public var blocklists: [Blocklist]
    public var settings: AppSettings
    public var values: [String: String]

    public init(createdAt: Date = Date(), groups: [RuleGroup], rules: [Rule], appGroups: [AppGroup], profiles: [Profile],
                blocklists: [Blocklist], settings: AppSettings, values: [String: String]) {
        self.version = Self.currentVersion; self.createdAt = createdAt; self.groups = groups; self.rules = rules
        self.appGroups = appGroups; self.profiles = profiles; self.blocklists = blocklists; self.settings = settings; self.values = values
    }

    public enum ReadError: Error, Equatable, LocalizedError {
        case tooLarge, newer, invalid(String)
        public var errorDescription: String? {
            switch self {
            case .tooLarge: "The file is too large to be a backup."
            case .newer: "This backup was made by a newer version of eNGF."
            case .invalid(let reason): "The backup is not valid: \(reason)"
            }
        }
    }

    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }

    public static func decode(_ data: Data) throws -> SettingsBackup {
        guard data.count <= maxBytes else { throw ReadError.tooLarge }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        let backup: SettingsBackup
        do { backup = try decoder.decode(SettingsBackup.self, from: data) }
        catch { throw ReadError.invalid("it could not be read") }
        guard backup.version <= currentVersion else { throw ReadError.newer }
        let groupIDs = Set(backup.groups.map(\.id))
        guard !groupIDs.isEmpty else { throw ReadError.invalid("it holds no rule group") }
        for rule in backup.rules {
            if let issue = RuleValidator.validate(rule).first { throw ReadError.invalid("rule “\(rule.displayName())”: \(issue)") }
            if !groupIDs.contains(rule.groupID) { throw ReadError.invalid("rule “\(rule.displayName())” refers to a missing group") }
        }
        return backup
    }
}

public extension AppSettings {
    func keepingLocal(from local: AppSettings) -> AppSettings {
        var result = self
        func keep<Value>(_ path: WritableKeyPath<AppSettings, Value>) { result[keyPath: path] = local[keyPath: path] }
        keep(\.threatIntelProvider); keep(\.checkNewAddressesAutomatically); keep(\.threatIntelAPIKey); keep(\.threatIntelParkedKeys); keep(\.threatIntelBaseURL)
        keep(\.shodanAPIKey); keep(\.censysToken); keep(\.censysOrganizationID); keep(\.urlscanAPIKey); keep(\.openHashToken); keep(\.lookUpPrograms); keep(\.threatIntelBackups); keep(\.abuseIPDBDailyLimit)
        keep(\.aiExplanationsEnabled); keep(\.aiEndpointURL); keep(\.aiModel); keep(\.aiProvider); keep(\.aiProviderModels); keep(\.aiIncludesCommandLine); keep(\.reviewsAIRequests)
        keep(\.resolveHostNames); keep(\.monitorHidesListening); keep(\.monitorHidesLoopback); keep(\.lookUpPorts); keep(\.lookUpPopularity); keep(\.updateCityDatabaseMonthly); keep(\.updateCountryDatabaseMonthly); keep(\.updatesDoHList); keep(\.checksKnownFlaws); keep(\.asksNewServersOfFlawed)
        keep(\.dnsProtectionEnabled); keep(\.dnsUpstreamURL); keep(\.dnsAppResolvers); keep(\.dnsOverrides); keep(\.dnsSinkholeAddress); keep(\.exitLookupSource); keep(\.exitLookupURL); keep(\.syslogTarget); keep(\.syslogTransport); keep(\.syslogPinnedSHA256); keep(\.syslogAuditRecords); keep(\.webhookURL); keep(\.webhookTelegramChatID)
        keep(\.ruleSyncFolders); keep(\.ruleSyncID); keep(\.ruleSyncIncludesSettings); keep(\.ruleSyncSealed); keep(\.ruleSyncTrustedPeers); keep(\.hostsGuardEnabled)
        keep(\.settingsEditingProtected); keep(\.shortcutsMayLowerProtection); keep(\.shortcutsMayReadConnections)
        keep(\.commandLineEnabled); keep(\.commandLineMayChange); keep(\.ignoreSyntheticInput); keep(\.lockHidesContent); keep(\.lockAfterMinutes); keep(\.allowUnanswered); keep(\.inspectionExemptApps); keep(\.detonationAnalyzerPath); keep(\.tripwireCanariesEnabled)
        keep(\.tripwireCanaryLocation); keep(\.honeyPortEnabled); keep(\.launchAtLogin); keep(\.appearance); keep(\.keepDailyBackups); keep(\.reportSchedule); keep(\.reportFolderBookmark); keep(\.reportLastRun); keep(\.encryptSavedConfiguration); keep(\.revertRiskyChanges); keep(\.revertSeconds); keep(\.hiddenApps); keep(\.monitorShortcut); keep(\.panelShortcut)
        keep(\.homeLocationSource); keep(\.pinnedHomeLocation); keep(\.hasCompletedOnboarding); keep(\.learningUntil)
        keep(\.learningReviewSince); keep(\.callProfileID); keep(\.newAppsLetThrough)
        keep(\.captureAccessMode); keep(\.fileProtectionMode); keep(\.systemNoticesEnabled)
        keep(\.processTreeEnabled); keep(\.secretAccessMode); keep(\.asksAfterSecretRead); keep(\.canaryWatchEnabled); keep(\.autostartWatchEnabled); keep(\.tellingLaunchesEnabled); keep(\.encryptionMode)
        keep(\.launchBlockingEnabled); keep(\.launchAskEnabled)
        keep(\.captureAccessRules); keep(\.secretAccessRules); keep(\.launchAllowances); keep(\.encryptionRules)
        keep(\.alertsIgnoredKinds); keep(\.alertsIgnoredHosts)
        keep(\.localRanges); keep(\.routingEnabled); keep(\.alertsClearedAt)
        keep(\.historyRetentionDays); keep(\.evidenceRetentionDays)
        result.appLimits = AppLimit.keepingLiftedDays(appLimits, from: local.appLimits)
        result.takeStricterProtection(of: self, and: local)
        return result
    }

    var forSharing: AppSettings {
        var result = keepingLocal(from: AppSettings())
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
         (\.readServerNames, true)]
    }

    private static var accessRules: [WritableKeyPath<AppSettings, [CaptureAccessRule]>] { [\.captureAccessRules, \.secretAccessRules, \.encryptionRules] }

    private mutating func takeStricterProtection(of file: AppSettings, and local: AppSettings) {
        for (path, protects) in Self.protectionSwitches {
            self[keyPath: path] = file[keyPath: path] == protects || local[keyPath: path] == protects ? protects : !protects
        }
        inspectionCatalogRules = local.inspectionCatalogRules.union(file.inspectionCatalogRules)
        inspectionDropRules = local.inspectionDropRules.union(file.inspectionDropRules)
        connectionRates = local.connectionRates.mode == .off ? file.connectionRates : local.connectionRates
        if file.connectionRates.mode.strictness > connectionRates.mode.strictness { connectionRates.mode = file.connectionRates.mode }
        connectionRates.detectsScans = file.connectionRates.detectsScans || local.connectionRates.detectsScans
        for path in Self.accessRules {
            let mine = local[keyPath: path]
            let added = file[keyPath: path].filter { rule in !rule.allow && !mine.contains { $0.namesSameProgram(as: rule) } }
            self[keyPath: path] = mine + added.prefix(max(0, CaptureAccessConfig.maximumRules - mine.count))
        }
    }
}
