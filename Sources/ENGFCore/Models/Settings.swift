import Foundation

public struct AppSettings: Sendable, Codable, Hashable {

    public enum CanaryLocation: String, Sendable, Codable, CaseIterable {
        case documentsAndDesktop, documents, desktop

        public var title: String {
            switch self {
            case .documentsAndDesktop: tr("Documents and Desktop")
            case .documents: tr("Documents")
            case .desktop: tr("Desktop")
            }
        }

        public var folders: [String] {
            switch self {
            case .documentsAndDesktop: ["Documents", "Desktop"]
            case .documents: ["Documents"]
            case .desktop: ["Desktop"]
            }
        }
    }

    public var showMenuBarIcon: Bool = true
    public var menuBarItem = MenuBarItemStyle()
    public var panelRates: PanelRates = .never
    public var monitorActivityStyle: MonitorActivityStyle = .chart
    public var showDockIcon: Bool = false
    public var launchAtLogin: Bool = false
    public var showAlerts: Bool = true
    public var playAlertSound: Bool = false
    public var historyRetentionDays: Int = 90
    public var switchProfilesAutomatically: Bool = true
    public var askOnUnknownNetwork: Bool = false
    public var callProfileID: UUID?
    public var menuBarWidgets = MenuBarWidgetLayout.standard
    public var menuBarSections: MenuBarSectionLayout = .standard
    public var showLocations: Bool = true
    public var ratesInBits: Bool = false
    public var appearance: AppearanceChoice = .system
    public var reviewsAIRequests: Bool = true
    public var aiIncludesCommandLine: Bool = false
    public var monitorHidesListening: Bool = false
    public var keepAlertsMinimized: Bool = false
    public var appNotes: [String: String] = [:]
    public var monitorHidesLoopback: Bool = false
    public var defaultAlertScope: AlertDecision.ServerScope = .domain
    public var defaultAlertRemember: AlertDecision.Remember = .forever
    public var resolveHostNames: Bool = false
    public var lookUpPorts: Bool = false
    public var lookUpPopularity: Bool = false
    public var lookUpPrograms: Bool = false
    public var allowIncomingFromLocalNetwork: Bool = true
    public var updateCityDatabaseMonthly: Bool = false
    public var updateCountryDatabaseMonthly: Bool = false
    public var homeLocationSource: HomeLocationSource = .region
    public var pinnedHomeLocation: GeoPoint?
    public var askBeforeQuitting: Bool = true
    public var autoUpdateBlocklists: Bool = true
    public var reviewBlocklistUpdates: Bool = false
    public var alertTimeout: Int = 120
    public var allowUnanswered: Bool = false
    public var blocksWhenClosed: Bool = false
    public var readServerNames: Bool = false
    public var blocklistsFollowAliases: Bool = false
    public var countsUnknownCountries: Bool = false
    public var helpersAnyProgram: Bool = false
    public var vpnKillSwitch: Bool = false
    public var revertRiskyChanges: Bool = true
    public var revertSeconds: Int = RevertWindow.defaultSeconds
    public var exitLookupSource: ExitLookupSource = .openDNS
    public var exitLookupURL: String = ""
    public var routingEnabled: Bool = true
    public var callModeOn: Bool = false
    public var callModeApps: [AppRef] = []
    public var appLimits: [AppLimit] = []
    public var dataLimitWarningPercent: Int = DataLimits.defaultWarningPercent
    public var inspectionEnabled: Bool = false
    public var intrusionDetection: Bool = false
    public var intrusionPrevention: Bool = false
    public var inspectionBlocksMismatch: Bool = false
    public var inspectionBlocksWeakTls: Bool = false
    public var keepsEvidence: Bool = false
    public var recordsTlsPosture: Bool = false
    public var evidenceRetentionDays: Int = EvidencePolicy.defaultRetentionDays
    public var connectionRates = ConnectionRatePolicy()
    public var inspectionCatalogRules: Set<Int> = PacketRuleCatalog.liveDefaults
    public var inspectionCatalogRevision: Int = PacketRuleCatalog.revision
    public var inspectionUsesImportedRules: Bool = true
    public var inspectionDropRules: Set<Int> = []
    public var inspectionExemptApps: [AppRef] = []
    public var ruleSyncFolders: [String] = []
    public var ruleSyncID: String = ""
    public var localRanges: [String] = []
    public var hiddenApps: [HiddenApp] = []
    public var encryptSavedConfiguration: Bool = true
    public var ruleSyncIncludesSettings = false
    public var ruleSyncSealed = false
    public var ruleSyncTrustedPeers: [SyncCard] = []
    public var hostsGuardEnabled = false
    public var threatIntelProvider: ThreatIntelProvider = .none
    public var checkNewAddressesAutomatically: Bool = false
    public var threatIntelAPIKey: String = ""
    public var threatIntelParkedKeys: [String: String] = [:]
    public var threatIntelBaseURL: String = ""
    public var shodanAPIKey: String = ""
    public var censysToken: String = ""
    public var censysOrganizationID: String = ""
    public var urlscanAPIKey: String = ""
    public var openHashToken: String = ""
    public var threatIntelBackups: [ThreatIntelAccount] = []
    public var abuseIPDBDailyLimit: Int = AppSettings.abuseIPDBPlans[0].limit
    public var threatIntelAccounts: [ThreatIntelAccount] {
        guard threatIntelProvider != .none else { return [] }
        let main = ThreatIntelAccount(id: ThreatIntelAccount.primaryID, provider: threatIntelProvider, apiKey: threatIntelAPIKey,
                                      baseURL: threatIntelBaseURL,
                                      dailyLimit: threatIntelProvider == .abuseipdb ? abuseIPDBDailyLimit : nil)
        var seen = Set<ThreatIntelProvider>()
        return ([main] + threatIntelBackups).filter { $0.isConfigured && seen.insert($0.provider).inserted }
    }

    public static let abuseIPDBPlans: [(name: String, limit: Int)] = [
        ("Standard", 1_000), ("Webmaster", 3_000), ("Supporter", 5_000), ("Basic", 10_000), ("Premium", 50_000),
    ]
    public var aiExplanationsEnabled: Bool = false
    public var aiEndpointURL: String = "http://127.0.0.1:8000/v1"
    public var aiModel: String = ""
    public var aiProvider: AIProvider = .custom
    public var aiProviderModels: [String: String] = [:]
    public var alertsIgnoredKinds: [String] = []
    public var alertsIgnoredHosts: [String] = []
    public var volumeBaselineEnabled: Bool = true
    public var notificationsEnabled: Bool = true
    public var notifyOnPrompts: Bool = true
    public var notifyOnThreats: Bool = true
    public var notifyOnDevices: Bool = true
    public var windowStaysOnTop: Bool = false
    public var monitorShortcut: Bool = false
    public var panelShortcut: PanelShortcut = .off
    public var keepDailyBackups: Bool = true
    public var reportSchedule: ReportSchedule = .off
    public var reportFolderBookmark: Data?
    public var reportLastRun: Date?
    public var notifyOnProfileSwitch: Bool = true
    public var notifyOnSyncOffers: Bool = true
    public var notifyOnTimeouts: Bool = true
    public var notifyOnListFailures: Bool = true
    public var notifyOnSilentDecisions: Bool = false
    public var settingsEditingProtected: Bool = false
    public var hasCompletedOnboarding: Bool = false
    public var learningUntil: Date?
    public var learningReviewSince: Date?
    public var newAppReportDays: Int = 3
    public var newAppsLetThrough: Bool = false
    public var newAppsHeld: Bool = false
    public var shortcutsMayLowerProtection: Bool = false
    public var shortcutsMayReadConnections: Bool = false
    public var widgetsEnabled: Bool = true
    public var dnsProtectionEnabled: Bool = false
    public var dnsUpstreamURL: String = ""
    public var dnsAppResolvers: [String] = []
    public var dnsBlockedSuffixes: [String] = []
    public var dnsBlockedTypes: [Int] = []
    public var dnsOverrides: [String] = []
    public var dnsSinkholeAddress: String = ""
    public var syslogTarget: String = ""
    public var dnsSinkholeBlocklists: Bool = false
    public var detonationAnalyzerPath: String = ""
    public var commandLineEnabled: Bool = false
    public var commandLineMayChange: Bool = false
    public var commandLineAsksFirst: Bool = true
    public var aiAppsMayAsk: Bool = false
    public var syslogFormat: SyslogFormat = .rfc3164
    public var syslogTransport: SyslogTransport = .udp
    public var syslogPinnedSHA256: String = ""
    public var syslogAuditRecords: Bool = false
    public var markAutoRulesUnapproved: Bool = true
    public var attackPatternAutoBlockEnabled: Bool = false
    public var attackPatternAutoBlockTTLMinutes: Int = 15
    public var autoLockdownOnCritical: Bool = false
    public var webhookURL: String = ""
    public var webhookTelegramChatID: String = ""
    public var alertsClearedAt: Date?
    public var tripwireCanariesEnabled: Bool = false
    public var tripwireCanaryLocation: CanaryLocation = .documentsAndDesktop
    public var honeyPortEnabled: Bool = false
    public var captureAccessMode: CaptureAccessMode = .off
    public var captureAccessRules: [CaptureAccessRule] = []
    public var fileProtectionMode: CaptureAccessMode = .off
    public var systemNoticesEnabled = false
    public var processTreeEnabled = false
    public var secretAccessMode: CaptureAccessMode = .off
    public var secretAccessRules: [CaptureAccessRule] = []
    public var envFileMode: CaptureAccessMode = .off
    public var envFileRules: [CaptureAccessRule] = []
    public var asksAfterSecretRead = false
    public var canaryWatchEnabled = false
    public var autostartWatchEnabled = false
    public var tellingLaunchesEnabled = false
    public var encryptionMode: CaptureAccessMode = .off
    public var encryptionRules: [CaptureAccessRule] = []
    public var launchBlockingEnabled = false
    public var launchRules: [LaunchRule] = []
    public var launchAskEnabled = false
    public var launchAllowances: [LaunchAllowance] = []
    public var spoofDetectionEnabled: Bool = true
    public var updatesDoHList: Bool = false
    public var checksKnownFlaws = false
    public var asksNewServersOfFlawed = false

    public var unusedRuleDays: Int = 90
    public var ignoreSyntheticInput: Bool = false
    public var lockHidesContent: Bool = false
    public var lockAfterMinutes: Int = 0

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case panelRates, monitorActivityStyle
        case showMenuBarIcon, menuBarItem, showDockIcon, launchAtLogin, showAlerts, playAlertSound, historyRetentionDays
        case menuBarSections
        case menuBarWidgets, callProfileID, askOnUnknownNetwork, switchProfilesAutomatically, showLocations, monitorHidesListening, keepAlertsMinimized, appNotes, monitorHidesLoopback, defaultAlertScope, defaultAlertRemember, resolveHostNames, lookUpPorts, lookUpPopularity, lookUpPrograms
        case allowIncomingFromLocalNetwork, updateCityDatabaseMonthly, homeLocationSource, pinnedHomeLocation
        case updateCountryDatabaseMonthly
        case askBeforeQuitting
        case ratesInBits, reviewsAIRequests, aiIncludesCommandLine, appearance
        case autoUpdateBlocklists, reviewBlocklistUpdates
        case alertTimeout, allowUnanswered, blocksWhenClosed, readServerNames, blocklistsFollowAliases, countsUnknownCountries, helpersAnyProgram, vpnKillSwitch, exitLookupSource, exitLookupURL
        case revertRiskyChanges, revertSeconds
        case routingEnabled, callModeOn, callModeApps, appLimits, dataLimitWarningPercent
        case inspectionEnabled, intrusionDetection, intrusionPrevention, inspectionCatalogRules, inspectionCatalogRevision, inspectionUsesImportedRules, inspectionDropRules, inspectionExemptApps
        case inspectionBlocksMismatch, inspectionBlocksWeakTls, connectionRates, recordsTlsPosture, keepsEvidence, evidenceRetentionDays
        case ruleSyncFolders, ruleSyncID, ruleSyncIncludesSettings, ruleSyncSealed, ruleSyncTrustedPeers, hostsGuardEnabled, localRanges, encryptSavedConfiguration, hiddenApps
        case checkNewAddressesAutomatically
        case threatIntelProvider, threatIntelAPIKey, threatIntelParkedKeys, threatIntelBaseURL, shodanAPIKey, censysToken, censysOrganizationID, urlscanAPIKey, openHashToken, threatIntelBackups, abuseIPDBDailyLimit
        case aiExplanationsEnabled, aiEndpointURL, aiModel, aiProvider, aiProviderModels, alertsClearedAt
        case notificationsEnabled, notifyOnPrompts, notifyOnThreats, notifyOnDevices
        case notifyOnSyncOffers, notifyOnProfileSwitch, notifyOnTimeouts, notifyOnListFailures, notifyOnSilentDecisions
        case keepDailyBackups, windowStaysOnTop, monitorShortcut, panelShortcut
        case reportSchedule, reportFolderBookmark, reportLastRun
        case settingsEditingProtected, hasCompletedOnboarding, learningUntil, learningReviewSince, newAppReportDays, newAppsLetThrough, newAppsHeld, shortcutsMayLowerProtection, shortcutsMayReadConnections
        case dnsProtectionEnabled, dnsAppResolvers, dnsUpstreamURL, dnsBlockedSuffixes, dnsOverrides, dnsSinkholeAddress, dnsBlockedTypes, syslogTarget, syslogFormat, syslogTransport, syslogPinnedSHA256, syslogAuditRecords, dnsSinkholeBlocklists, detonationAnalyzerPath, commandLineEnabled, commandLineMayChange, commandLineAsksFirst, aiAppsMayAsk, markAutoRulesUnapproved,
             attackPatternAutoBlockEnabled, attackPatternAutoBlockTTLMinutes, autoLockdownOnCritical,
             webhookURL, webhookTelegramChatID
        case unusedRuleDays, ignoreSyntheticInput, lockHidesContent, lockAfterMinutes, widgetsEnabled
        case tripwireCanariesEnabled, tripwireCanaryLocation, honeyPortEnabled, spoofDetectionEnabled, updatesDoHList, checksKnownFlaws, asksNewServersOfFlawed
        case captureAccessMode, captureAccessRules, fileProtectionMode, systemNoticesEnabled
        case processTreeEnabled, secretAccessMode, secretAccessRules, asksAfterSecretRead, canaryWatchEnabled, autostartWatchEnabled, tellingLaunchesEnabled
        case encryptionMode, encryptionRules, envFileMode, envFileRules
        case launchBlockingEnabled, launchRules, launchAskEnabled, launchAllowances
        case alertsIgnoredKinds, alertsIgnoredHosts, volumeBaselineEnabled
    }

    public init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try c.fill(&showMenuBarIcon, .showMenuBarIcon)
        menuBarItem = try c.decodeIfPresent(MenuBarItemStyle.self, forKey: .menuBarItem)
            ?? MenuBarItemStyle(earlier: decoder.container(keyedBy: EarlierMenuBarKeys.self))
        try c.fill(&showDockIcon, .showDockIcon)
        try c.fill(&launchAtLogin, .launchAtLogin)
        try c.fill(&showAlerts, .showAlerts)
        try c.fill(&playAlertSound, .playAlertSound)
        try c.fill(&lockHidesContent, .lockHidesContent)
        try c.fill(&lockAfterMinutes, .lockAfterMinutes)
        try c.fill(&ignoreSyntheticInput, .ignoreSyntheticInput)
        try c.fill(&unusedRuleDays, .unusedRuleDays)
        try c.fill(&historyRetentionDays, .historyRetentionDays)
        try c.fill(&switchProfilesAutomatically, .switchProfilesAutomatically)
        try c.fill(&askOnUnknownNetwork, .askOnUnknownNetwork)
        try c.fill(&callProfileID, .callProfileID)
        menuBarWidgets = (try? c.decodeIfPresent(MenuBarWidgetLayout.self, forKey: .menuBarWidgets))
            ?? MenuBarWidgetLayout(tiles: try? decoder.container(keyedBy: EarlierMenuBarKeys.self).decode([MenuBarFigure].self, forKey: .menuBarFigures))
        c.fillLeniently(&menuBarSections, .menuBarSections)
        try c.fill(&showLocations, .showLocations)
        try c.fill(&ratesInBits, .ratesInBits)
        c.fillLeniently(&appearance, .appearance)
        try c.fill(&reviewsAIRequests, .reviewsAIRequests)
        try c.fill(&aiIncludesCommandLine, .aiIncludesCommandLine)
        c.fillLeniently(&panelRates, .panelRates)
        c.fillLeniently(&monitorActivityStyle, .monitorActivityStyle)
        try c.fill(&monitorHidesListening, .monitorHidesListening)
        try c.fill(&keepAlertsMinimized, .keepAlertsMinimized)
        try c.fill(&appNotes, .appNotes)
        try c.fill(&monitorHidesLoopback, .monitorHidesLoopback)
        try c.fill(&defaultAlertScope, .defaultAlertScope)
        try c.fill(&defaultAlertRemember, .defaultAlertRemember)
        try c.fill(&resolveHostNames, .resolveHostNames)
        try c.fill(&lookUpPorts, .lookUpPorts)
        try c.fill(&lookUpPopularity, .lookUpPopularity)
        try c.fill(&lookUpPrograms, .lookUpPrograms)
        try c.fill(&allowIncomingFromLocalNetwork, .allowIncomingFromLocalNetwork)
        try c.fill(&updateCityDatabaseMonthly, .updateCityDatabaseMonthly)
        try c.fill(&updateCountryDatabaseMonthly, .updateCountryDatabaseMonthly)
        c.fillLeniently(&homeLocationSource, .homeLocationSource)
        try c.fill(&pinnedHomeLocation, .pinnedHomeLocation)
        try c.fill(&askBeforeQuitting, .askBeforeQuitting)
        try c.fill(&autoUpdateBlocklists, .autoUpdateBlocklists)
        try c.fill(&reviewBlocklistUpdates, .reviewBlocklistUpdates)
        try c.fill(&alertTimeout, .alertTimeout)
        try c.fill(&allowUnanswered, .allowUnanswered)
        try c.fill(&blocksWhenClosed, .blocksWhenClosed)
        try c.fill(&readServerNames, .readServerNames)
        try c.fill(&blocklistsFollowAliases, .blocklistsFollowAliases)
        try c.fill(&countsUnknownCountries, .countsUnknownCountries)
        try c.fill(&helpersAnyProgram, .helpersAnyProgram)
        try c.fill(&vpnKillSwitch, .vpnKillSwitch)
        c.fillLeniently(&revertRiskyChanges, .revertRiskyChanges)
        c.fillLeniently(&revertSeconds, .revertSeconds)
        revertSeconds = RevertWindow.bounded(seconds: revertSeconds)
        c.fillLeniently(&exitLookupSource, .exitLookupSource)
        try c.fill(&exitLookupURL, .exitLookupURL)
        try c.fill(&routingEnabled, .routingEnabled)
        try c.fill(&callModeOn, .callModeOn)
        try c.fill(&callModeApps, .callModeApps)
        try c.fill(&appLimits, .appLimits)
        try c.fill(&dataLimitWarningPercent, .dataLimitWarningPercent)
        dataLimitWarningPercent = DataLimits.clampedPercent(dataLimitWarningPercent)
        try c.fill(&inspectionEnabled, .inspectionEnabled)
        try c.fill(&intrusionDetection, .intrusionDetection)
        try c.fill(&intrusionPrevention, .intrusionPrevention)
        try c.fill(&inspectionCatalogRules, .inspectionCatalogRules)
        if !c.contains(.inspectionCatalogRevision), inspectionCatalogRules == PacketRuleCatalog.earlierLiveDefaults { inspectionCatalogRules = PacketRuleCatalog.liveDefaults }
        try c.fill(&inspectionUsesImportedRules, .inspectionUsesImportedRules)
        try c.fill(&inspectionDropRules, .inspectionDropRules)
        try c.fill(&inspectionExemptApps, .inspectionExemptApps)
        try c.fill(&inspectionBlocksMismatch, .inspectionBlocksMismatch)
        c.fillLeniently(&inspectionBlocksWeakTls, .inspectionBlocksWeakTls)
        try c.fill(&recordsTlsPosture, .recordsTlsPosture)
        try c.fill(&keepsEvidence, .keepsEvidence)
        try c.fill(&evidenceRetentionDays, .evidenceRetentionDays)
        evidenceRetentionDays = EvidencePolicy.clampedDays(evidenceRetentionDays)
        c.fillLeniently(&connectionRates, .connectionRates)
        try c.fill(&ruleSyncFolders, .ruleSyncFolders)
        try c.fill(&localRanges, .localRanges)
        try c.fill(&encryptSavedConfiguration, .encryptSavedConfiguration)
        try c.fill(&hiddenApps, .hiddenApps)
        try c.fill(&ruleSyncID, .ruleSyncID)
        try c.fill(&ruleSyncIncludesSettings, .ruleSyncIncludesSettings)
        try c.fill(&ruleSyncSealed, .ruleSyncSealed)
        try c.fill(&ruleSyncTrustedPeers, .ruleSyncTrustedPeers)
        try c.fill(&hostsGuardEnabled, .hostsGuardEnabled)
        try c.fill(&threatIntelProvider, .threatIntelProvider)
        try c.fill(&checkNewAddressesAutomatically, .checkNewAddressesAutomatically)
        try c.fill(&threatIntelAPIKey, .threatIntelAPIKey)
        c.fillLeniently(&threatIntelParkedKeys, .threatIntelParkedKeys)
        try c.fill(&threatIntelBaseURL, .threatIntelBaseURL)
        try c.fill(&abuseIPDBDailyLimit, .abuseIPDBDailyLimit)
        try c.fill(&shodanAPIKey, .shodanAPIKey)
        try c.fill(&censysToken, .censysToken)
        try c.fill(&censysOrganizationID, .censysOrganizationID)
        try c.fill(&urlscanAPIKey, .urlscanAPIKey)
        try c.fill(&openHashToken, .openHashToken)
        try c.fill(&threatIntelBackups, .threatIntelBackups)
        try c.fill(&aiExplanationsEnabled, .aiExplanationsEnabled)
        try c.fill(&aiEndpointURL, .aiEndpointURL)
        try c.fill(&aiModel, .aiModel)
        c.fillLeniently(&aiProvider, .aiProvider)
        try c.fill(&aiProviderModels, .aiProviderModels)
        try c.fill(&alertsClearedAt, .alertsClearedAt)
        try c.fill(&notificationsEnabled, .notificationsEnabled)
        try c.fill(&notifyOnPrompts, .notifyOnPrompts)
        try c.fill(&notifyOnThreats, .notifyOnThreats)
        try c.fill(&notifyOnDevices, .notifyOnDevices)
        try c.fill(&windowStaysOnTop, .windowStaysOnTop)
        try c.fill(&monitorShortcut, .monitorShortcut)
        c.fillLeniently(&panelShortcut, .panelShortcut)
        try c.fill(&keepDailyBackups, .keepDailyBackups)
        try c.fill(&reportSchedule, .reportSchedule)
        try c.fill(&reportFolderBookmark, .reportFolderBookmark)
        try c.fill(&reportLastRun, .reportLastRun)
        try c.fill(&notifyOnProfileSwitch, .notifyOnProfileSwitch)
        try c.fill(&notifyOnSyncOffers, .notifyOnSyncOffers)
        try c.fill(&notifyOnTimeouts, .notifyOnTimeouts)
        try c.fill(&notifyOnListFailures, .notifyOnListFailures)
        try c.fill(&notifyOnSilentDecisions, .notifyOnSilentDecisions)
        try c.fill(&settingsEditingProtected, .settingsEditingProtected)
        try c.fill(&hasCompletedOnboarding, .hasCompletedOnboarding)
        try c.fill(&learningUntil, .learningUntil)
        try c.fill(&learningReviewSince, .learningReviewSince)
        try c.fill(&newAppReportDays, .newAppReportDays)
        try c.fill(&newAppsLetThrough, .newAppsLetThrough)
        try c.fill(&newAppsHeld, .newAppsHeld)
        try c.fill(&shortcutsMayLowerProtection, .shortcutsMayLowerProtection)
        try c.fill(&shortcutsMayReadConnections, .shortcutsMayReadConnections)
        try c.fill(&widgetsEnabled, .widgetsEnabled)
        try c.fill(&dnsProtectionEnabled, .dnsProtectionEnabled)
        try c.fill(&dnsAppResolvers, .dnsAppResolvers)
        try c.fill(&dnsUpstreamURL, .dnsUpstreamURL)
        try c.fill(&dnsBlockedSuffixes, .dnsBlockedSuffixes)
        try c.fill(&dnsOverrides, .dnsOverrides)
        try c.fill(&dnsSinkholeAddress, .dnsSinkholeAddress)
        try c.fill(&dnsBlockedTypes, .dnsBlockedTypes)
        try c.fill(&syslogTarget, .syslogTarget)
        try c.fill(&dnsSinkholeBlocklists, .dnsSinkholeBlocklists)
        try c.fill(&detonationAnalyzerPath, .detonationAnalyzerPath)
        try c.fill(&commandLineMayChange, .commandLineMayChange)
        try c.fill(&commandLineAsksFirst, .commandLineAsksFirst)
        try c.fill(&aiAppsMayAsk, .aiAppsMayAsk)
        try c.fill(&commandLineEnabled, .commandLineEnabled)
        try c.fill(&syslogFormat, .syslogFormat)
        c.fillLeniently(&syslogTransport, .syslogTransport)
        try c.fill(&syslogPinnedSHA256, .syslogPinnedSHA256)
        try c.fill(&syslogAuditRecords, .syslogAuditRecords)
        try c.fill(&markAutoRulesUnapproved, .markAutoRulesUnapproved)
        try c.fill(&attackPatternAutoBlockEnabled, .attackPatternAutoBlockEnabled)
        try c.fill(&attackPatternAutoBlockTTLMinutes, .attackPatternAutoBlockTTLMinutes)
        try c.fill(&autoLockdownOnCritical, .autoLockdownOnCritical)
        try c.fill(&webhookURL, .webhookURL)
        try c.fill(&webhookTelegramChatID, .webhookTelegramChatID)
        try c.fill(&tripwireCanariesEnabled, .tripwireCanariesEnabled)
        c.fillLeniently(&tripwireCanaryLocation, .tripwireCanaryLocation)
        try c.fill(&honeyPortEnabled, .honeyPortEnabled)
        try c.fill(&spoofDetectionEnabled, .spoofDetectionEnabled)
        c.fillLeniently(&captureAccessMode, .captureAccessMode)
        c.fillLeniently(&captureAccessRules, .captureAccessRules)
        c.fillLeniently(&fileProtectionMode, .fileProtectionMode)
        try c.fill(&systemNoticesEnabled, .systemNoticesEnabled)
        try c.fill(&processTreeEnabled, .processTreeEnabled)
        c.fillLeniently(&secretAccessMode, .secretAccessMode)
        c.fillLeniently(&secretAccessRules, .secretAccessRules)
        try c.fill(&asksAfterSecretRead, .asksAfterSecretRead)
        try c.fill(&canaryWatchEnabled, .canaryWatchEnabled)
        try c.fill(&autostartWatchEnabled, .autostartWatchEnabled)
        try c.fill(&tellingLaunchesEnabled, .tellingLaunchesEnabled)
        c.fillLeniently(&encryptionMode, .encryptionMode)
        c.fillLeniently(&encryptionRules, .encryptionRules)
        c.fillLeniently(&envFileMode, .envFileMode)
        c.fillLeniently(&envFileRules, .envFileRules)
        try c.fill(&launchBlockingEnabled, .launchBlockingEnabled)
        c.fillLeniently(&launchRules, .launchRules)
        try c.fill(&launchAskEnabled, .launchAskEnabled)
        c.fillLeniently(&launchAllowances, .launchAllowances)
        try c.fill(&updatesDoHList, .updatesDoHList)
        try c.fill(&checksKnownFlaws, .checksKnownFlaws)
        try c.fill(&asksNewServersOfFlawed, .asksNewServersOfFlawed)
        try c.fill(&alertsIgnoredKinds, .alertsIgnoredKinds)
        try c.fill(&alertsIgnoredHosts, .alertsIgnoredHosts)
        try c.fill(&volumeBaselineEnabled, .volumeBaselineEnabled)
    }
}

public struct HiddenApp: Codable, Hashable, Sendable, Identifiable {
    public static let maximum = 200
    public var id: String
    public var name: String
    public init(id: String, name: String) { self.id = id; self.name = name }
}

public enum AppearanceChoice: String, Codable, CaseIterable, Sendable {
    case system, light, dark
}
