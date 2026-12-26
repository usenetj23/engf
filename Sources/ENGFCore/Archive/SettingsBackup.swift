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
        keep(\.resolveHostNames); keep(\.monitorHidesListening); keep(\.monitorHidesLoopback); keep(\.lookUpPorts); keep(\.updateCityDatabaseMonthly); keep(\.updateCountryDatabaseMonthly); keep(\.updatesDoHList); keep(\.checksKnownFlaws); keep(\.asksNewServersOfFlawed)
        keep(\.dnsProtectionEnabled); keep(\.dnsUpstreamURL); keep(\.dnsAppResolvers); keep(\.exitLookupSource); keep(\.exitLookupURL); keep(\.syslogTarget); keep(\.syslogTransport); keep(\.syslogPinnedSHA256); keep(\.syslogAuditRecords); keep(\.webhookURL); keep(\.webhookTelegramChatID)
        keep(\.ruleSyncFolders); keep(\.ruleSyncID); keep(\.ruleSyncIncludesSettings); keep(\.ruleSyncSealed); keep(\.ruleSyncTrustedPeers); keep(\.hostsGuardEnabled)
        keep(\.settingsEditingProtected); keep(\.shortcutsMayLowerProtection); keep(\.shortcutsMayReadConnections)
        keep(\.commandLineEnabled); keep(\.commandLineMayChange); keep(\.ignoreSyntheticInput); keep(\.lockHidesContent); keep(\.lockAfterMinutes); keep(\.allowUnanswered); keep(\.inspectionExemptApps); keep(\.detonationAnalyzerPath); keep(\.tripwireCanariesEnabled)
        keep(\.tripwireCanaryLocation); keep(\.honeyPortEnabled); keep(\.launchAtLogin); keep(\.appearance); keep(\.keepDailyBackups); keep(\.reportSchedule); keep(\.reportFolderBookmark); keep(\.reportLastRun); keep(\.encryptSavedConfiguration); keep(\.revertRiskyChanges); keep(\.revertSeconds); keep(\.hiddenApps); keep(\.monitorShortcut); keep(\.panelShortcut)
        keep(\.homeLocationSource); keep(\.pinnedHomeLocation); keep(\.hasCompletedOnboarding); keep(\.learningUntil)
        keep(\.learningReviewSince); keep(\.callProfileID); keep(\.newAppsLetThrough)
        keep(\.captureAccessMode); keep(\.fileProtectionMode); keep(\.systemNoticesEnabled)
        keep(\.processTreeEnabled); keep(\.secretAccessMode); keep(\.asksAfterSecretRead); keep(\.canaryWatchEnabled); keep(\.autostartWatchEnabled); keep(\.tellingLaunchesEnabled); keep(\.encryptionMode)
        keep(\.launchBlockingEnabled); keep(\.launchAskEnabled)
        return result
    }
}
