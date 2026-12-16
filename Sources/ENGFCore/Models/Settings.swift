import Foundation

public struct AppSettings: Sendable, Codable, Hashable {

    public enum CanaryLocation: String, Sendable, Codable, CaseIterable {
        case documentsAndDesktop, documents, desktop

        public var title: String {
            switch self {
            case .documentsAndDesktop: "Documents and Desktop"
            case .documents: "Documents"
            case .desktop: "Desktop"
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
    public var monitorHidesListening: Bool = false
    public var keepAlertsMinimized: Bool = false
    public var appNotes: [String: String] = [:]
    public var monitorHidesLoopback: Bool = false
    public var defaultAlertScope: AlertDecision.ServerScope = .domain
    public var defaultAlertRemember: AlertDecision.Remember = .forever
    public var resolveHostNames: Bool = false
    public var lookUpPorts: Bool = false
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
    public var readServerNames: Bool = false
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
    public var threatIntelBaseURL: String = ""
    public var shodanAPIKey: String = ""
    public var censysToken: String = ""
    public var censysOrganizationID: String = ""
    public var urlscanAPIKey: String = ""
    public var threatIntelBackups: [ThreatIntelAccount] = []
    public var abuseIPDBDailyLimit: Int = AppSettings.abuseIPDBPlans[0].limit
    public var threatIntelAccounts: [ThreatIntelAccount] {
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
    public var spoofDetectionEnabled: Bool = true
    public var updatesDoHList: Bool = false

    public var unusedRuleDays: Int = 90
    public var ignoreSyntheticInput: Bool = false
    public var lockHidesContent: Bool = false
    public var lockAfterMinutes: Int = 0

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case panelRates, monitorActivityStyle
        case showMenuBarIcon, menuBarItem, showDockIcon, launchAtLogin, showAlerts, playAlertSound, historyRetentionDays
        case menuBarSections
        case menuBarWidgets, callProfileID, askOnUnknownNetwork, switchProfilesAutomatically, showLocations, monitorHidesListening, keepAlertsMinimized, appNotes, monitorHidesLoopback, defaultAlertScope, defaultAlertRemember, resolveHostNames, lookUpPorts
        case allowIncomingFromLocalNetwork, updateCityDatabaseMonthly, homeLocationSource, pinnedHomeLocation
        case updateCountryDatabaseMonthly
        case askBeforeQuitting
        case ratesInBits, reviewsAIRequests, appearance
        case autoUpdateBlocklists, reviewBlocklistUpdates
        case alertTimeout, allowUnanswered, readServerNames, helpersAnyProgram, vpnKillSwitch, exitLookupSource, exitLookupURL
        case revertRiskyChanges, revertSeconds
        case routingEnabled, callModeOn, callModeApps, appLimits, dataLimitWarningPercent
        case inspectionEnabled, intrusionDetection, intrusionPrevention, inspectionCatalogRules, inspectionUsesImportedRules, inspectionDropRules, inspectionExemptApps
        case inspectionBlocksMismatch, inspectionBlocksWeakTls, connectionRates, recordsTlsPosture, keepsEvidence, evidenceRetentionDays
        case ruleSyncFolders, ruleSyncID, ruleSyncIncludesSettings, ruleSyncSealed, ruleSyncTrustedPeers, hostsGuardEnabled, localRanges, encryptSavedConfiguration, hiddenApps
        case checkNewAddressesAutomatically
        case threatIntelProvider, threatIntelAPIKey, threatIntelBaseURL, shodanAPIKey, censysToken, censysOrganizationID, urlscanAPIKey, threatIntelBackups, abuseIPDBDailyLimit
        case aiExplanationsEnabled, aiEndpointURL, aiModel, aiProvider, aiProviderModels, alertsClearedAt
        case notificationsEnabled, notifyOnPrompts, notifyOnThreats, notifyOnDevices
        case notifyOnSyncOffers, notifyOnProfileSwitch, notifyOnTimeouts, notifyOnListFailures, notifyOnSilentDecisions
        case keepDailyBackups, windowStaysOnTop, monitorShortcut, panelShortcut
        case reportSchedule, reportFolderBookmark, reportLastRun
        case settingsEditingProtected, hasCompletedOnboarding, learningUntil, learningReviewSince, shortcutsMayLowerProtection, shortcutsMayReadConnections
        case dnsProtectionEnabled, dnsAppResolvers, dnsUpstreamURL, dnsBlockedSuffixes, dnsOverrides, dnsSinkholeAddress, dnsBlockedTypes, syslogTarget, syslogFormat, syslogTransport, syslogPinnedSHA256, syslogAuditRecords, dnsSinkholeBlocklists, detonationAnalyzerPath, commandLineEnabled, commandLineMayChange, markAutoRulesUnapproved,
             attackPatternAutoBlockEnabled, attackPatternAutoBlockTTLMinutes, autoLockdownOnCritical,
             webhookURL, webhookTelegramChatID
        case unusedRuleDays, ignoreSyntheticInput, lockHidesContent, lockAfterMinutes, widgetsEnabled
        case tripwireCanariesEnabled, tripwireCanaryLocation, honeyPortEnabled, spoofDetectionEnabled, updatesDoHList
        case captureAccessMode, captureAccessRules
        case alertsIgnoredKinds, alertsIgnoredHosts, volumeBaselineEnabled
    }

    public init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        showMenuBarIcon = try c.decodeIfPresent(Bool.self, forKey: .showMenuBarIcon) ?? showMenuBarIcon
        menuBarItem = try c.decodeIfPresent(MenuBarItemStyle.self, forKey: .menuBarItem)
            ?? MenuBarItemStyle(earlier: decoder.container(keyedBy: EarlierMenuBarKeys.self))
        showDockIcon = try c.decodeIfPresent(Bool.self, forKey: .showDockIcon) ?? showDockIcon
        launchAtLogin = try c.decodeIfPresent(Bool.self, forKey: .launchAtLogin) ?? launchAtLogin
        showAlerts = try c.decodeIfPresent(Bool.self, forKey: .showAlerts) ?? showAlerts
        playAlertSound = try c.decodeIfPresent(Bool.self, forKey: .playAlertSound) ?? playAlertSound
        lockHidesContent = try c.decodeIfPresent(Bool.self, forKey: .lockHidesContent) ?? lockHidesContent
        lockAfterMinutes = try c.decodeIfPresent(Int.self, forKey: .lockAfterMinutes) ?? lockAfterMinutes
        ignoreSyntheticInput = try c.decodeIfPresent(Bool.self, forKey: .ignoreSyntheticInput) ?? ignoreSyntheticInput
        unusedRuleDays = try c.decodeIfPresent(Int.self, forKey: .unusedRuleDays) ?? unusedRuleDays
        historyRetentionDays = try c.decodeIfPresent(Int.self, forKey: .historyRetentionDays) ?? historyRetentionDays
        switchProfilesAutomatically = try c.decodeIfPresent(Bool.self, forKey: .switchProfilesAutomatically) ?? switchProfilesAutomatically
        askOnUnknownNetwork = try c.decodeIfPresent(Bool.self, forKey: .askOnUnknownNetwork) ?? askOnUnknownNetwork
        callProfileID = try c.decodeIfPresent(UUID.self, forKey: .callProfileID)
        menuBarWidgets = (try? c.decodeIfPresent(MenuBarWidgetLayout.self, forKey: .menuBarWidgets))
            ?? MenuBarWidgetLayout(tiles: try? decoder.container(keyedBy: EarlierMenuBarKeys.self).decode([MenuBarFigure].self, forKey: .menuBarFigures))
        menuBarSections = (try? c.decodeIfPresent(MenuBarSectionLayout.self, forKey: .menuBarSections)) ?? .standard
        showLocations = try c.decodeIfPresent(Bool.self, forKey: .showLocations) ?? showLocations
        ratesInBits = try c.decodeIfPresent(Bool.self, forKey: .ratesInBits) ?? ratesInBits
        appearance = (try? c.decodeIfPresent(AppearanceChoice.self, forKey: .appearance)) ?? appearance
        reviewsAIRequests = try c.decodeIfPresent(Bool.self, forKey: .reviewsAIRequests) ?? reviewsAIRequests
        panelRates = (try? c.decodeIfPresent(PanelRates.self, forKey: .panelRates)) ?? panelRates
        monitorActivityStyle = (try? c.decodeIfPresent(MonitorActivityStyle.self, forKey: .monitorActivityStyle)) ?? monitorActivityStyle
        monitorHidesListening = try c.decodeIfPresent(Bool.self, forKey: .monitorHidesListening) ?? monitorHidesListening
        keepAlertsMinimized = try c.decodeIfPresent(Bool.self, forKey: .keepAlertsMinimized) ?? keepAlertsMinimized
        appNotes = try c.decodeIfPresent([String: String].self, forKey: .appNotes) ?? appNotes
        monitorHidesLoopback = try c.decodeIfPresent(Bool.self, forKey: .monitorHidesLoopback) ?? monitorHidesLoopback
        defaultAlertScope = try c.decodeIfPresent(AlertDecision.ServerScope.self, forKey: .defaultAlertScope) ?? defaultAlertScope
        defaultAlertRemember = try c.decodeIfPresent(AlertDecision.Remember.self, forKey: .defaultAlertRemember) ?? defaultAlertRemember
        resolveHostNames = try c.decodeIfPresent(Bool.self, forKey: .resolveHostNames) ?? resolveHostNames
        lookUpPorts = try c.decodeIfPresent(Bool.self, forKey: .lookUpPorts) ?? lookUpPorts
        allowIncomingFromLocalNetwork = try c.decodeIfPresent(Bool.self, forKey: .allowIncomingFromLocalNetwork) ?? allowIncomingFromLocalNetwork
        updateCityDatabaseMonthly = try c.decodeIfPresent(Bool.self, forKey: .updateCityDatabaseMonthly) ?? updateCityDatabaseMonthly
        updateCountryDatabaseMonthly = try c.decodeIfPresent(Bool.self, forKey: .updateCountryDatabaseMonthly) ?? updateCountryDatabaseMonthly
        homeLocationSource = (try? c.decodeIfPresent(HomeLocationSource.self, forKey: .homeLocationSource)) ?? homeLocationSource
        pinnedHomeLocation = try c.decodeIfPresent(GeoPoint.self, forKey: .pinnedHomeLocation)
        askBeforeQuitting = try c.decodeIfPresent(Bool.self, forKey: .askBeforeQuitting) ?? askBeforeQuitting
        autoUpdateBlocklists = try c.decodeIfPresent(Bool.self, forKey: .autoUpdateBlocklists) ?? autoUpdateBlocklists
        reviewBlocklistUpdates = try c.decodeIfPresent(Bool.self, forKey: .reviewBlocklistUpdates) ?? reviewBlocklistUpdates
        alertTimeout = try c.decodeIfPresent(Int.self, forKey: .alertTimeout) ?? alertTimeout
        allowUnanswered = try c.decodeIfPresent(Bool.self, forKey: .allowUnanswered) ?? allowUnanswered
        readServerNames = try c.decodeIfPresent(Bool.self, forKey: .readServerNames) ?? readServerNames
        helpersAnyProgram = try c.decodeIfPresent(Bool.self, forKey: .helpersAnyProgram) ?? helpersAnyProgram
        vpnKillSwitch = try c.decodeIfPresent(Bool.self, forKey: .vpnKillSwitch) ?? vpnKillSwitch
        revertRiskyChanges = (try? c.decodeIfPresent(Bool.self, forKey: .revertRiskyChanges)) ?? revertRiskyChanges
        revertSeconds = RevertWindow.bounded(seconds: (try? c.decodeIfPresent(Int.self, forKey: .revertSeconds)) ?? revertSeconds)
        exitLookupSource = (try? c.decodeIfPresent(ExitLookupSource.self, forKey: .exitLookupSource)) ?? exitLookupSource
        exitLookupURL = try c.decodeIfPresent(String.self, forKey: .exitLookupURL) ?? exitLookupURL
        routingEnabled = try c.decodeIfPresent(Bool.self, forKey: .routingEnabled) ?? routingEnabled
        callModeOn = try c.decodeIfPresent(Bool.self, forKey: .callModeOn) ?? callModeOn
        callModeApps = try c.decodeIfPresent([AppRef].self, forKey: .callModeApps) ?? callModeApps
        appLimits = try c.decodeIfPresent([AppLimit].self, forKey: .appLimits) ?? appLimits
        dataLimitWarningPercent = DataLimits.clampedPercent(try c.decodeIfPresent(Int.self, forKey: .dataLimitWarningPercent) ?? dataLimitWarningPercent)
        inspectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .inspectionEnabled) ?? inspectionEnabled
        intrusionDetection = try c.decodeIfPresent(Bool.self, forKey: .intrusionDetection) ?? intrusionDetection
        intrusionPrevention = try c.decodeIfPresent(Bool.self, forKey: .intrusionPrevention) ?? intrusionPrevention
        inspectionCatalogRules = try c.decodeIfPresent(Set<Int>.self, forKey: .inspectionCatalogRules) ?? inspectionCatalogRules
        inspectionUsesImportedRules = try c.decodeIfPresent(Bool.self, forKey: .inspectionUsesImportedRules) ?? inspectionUsesImportedRules
        inspectionDropRules = try c.decodeIfPresent(Set<Int>.self, forKey: .inspectionDropRules) ?? inspectionDropRules
        inspectionExemptApps = try c.decodeIfPresent([AppRef].self, forKey: .inspectionExemptApps) ?? inspectionExemptApps
        inspectionBlocksMismatch = try c.decodeIfPresent(Bool.self, forKey: .inspectionBlocksMismatch) ?? inspectionBlocksMismatch
        inspectionBlocksWeakTls = (try? c.decodeIfPresent(Bool.self, forKey: .inspectionBlocksWeakTls)) ?? inspectionBlocksWeakTls
        recordsTlsPosture = try c.decodeIfPresent(Bool.self, forKey: .recordsTlsPosture) ?? recordsTlsPosture
        keepsEvidence = try c.decodeIfPresent(Bool.self, forKey: .keepsEvidence) ?? keepsEvidence
        evidenceRetentionDays = EvidencePolicy.clampedDays(try c.decodeIfPresent(Int.self, forKey: .evidenceRetentionDays) ?? evidenceRetentionDays)
        connectionRates = (try? c.decodeIfPresent(ConnectionRatePolicy.self, forKey: .connectionRates)) ?? connectionRates
        ruleSyncFolders = try c.decodeIfPresent([String].self, forKey: .ruleSyncFolders) ?? ruleSyncFolders
        localRanges = try c.decodeIfPresent([String].self, forKey: .localRanges) ?? localRanges
        encryptSavedConfiguration = try c.decodeIfPresent(Bool.self, forKey: .encryptSavedConfiguration) ?? encryptSavedConfiguration
        hiddenApps = try c.decodeIfPresent([HiddenApp].self, forKey: .hiddenApps) ?? hiddenApps
        ruleSyncID = try c.decodeIfPresent(String.self, forKey: .ruleSyncID) ?? ruleSyncID
        ruleSyncIncludesSettings = try c.decodeIfPresent(Bool.self, forKey: .ruleSyncIncludesSettings) ?? ruleSyncIncludesSettings
        ruleSyncSealed = try c.decodeIfPresent(Bool.self, forKey: .ruleSyncSealed) ?? ruleSyncSealed
        ruleSyncTrustedPeers = try c.decodeIfPresent([SyncCard].self, forKey: .ruleSyncTrustedPeers) ?? ruleSyncTrustedPeers
        hostsGuardEnabled = try c.decodeIfPresent(Bool.self, forKey: .hostsGuardEnabled) ?? hostsGuardEnabled
        threatIntelProvider = try c.decodeIfPresent(ThreatIntelProvider.self, forKey: .threatIntelProvider) ?? threatIntelProvider
        checkNewAddressesAutomatically = try c.decodeIfPresent(Bool.self, forKey: .checkNewAddressesAutomatically) ?? checkNewAddressesAutomatically
        threatIntelAPIKey = try c.decodeIfPresent(String.self, forKey: .threatIntelAPIKey) ?? threatIntelAPIKey
        threatIntelBaseURL = try c.decodeIfPresent(String.self, forKey: .threatIntelBaseURL) ?? threatIntelBaseURL
        abuseIPDBDailyLimit = try c.decodeIfPresent(Int.self, forKey: .abuseIPDBDailyLimit) ?? abuseIPDBDailyLimit
        shodanAPIKey = try c.decodeIfPresent(String.self, forKey: .shodanAPIKey) ?? shodanAPIKey
        censysToken = try c.decodeIfPresent(String.self, forKey: .censysToken) ?? censysToken
        censysOrganizationID = try c.decodeIfPresent(String.self, forKey: .censysOrganizationID) ?? censysOrganizationID
        urlscanAPIKey = try c.decodeIfPresent(String.self, forKey: .urlscanAPIKey) ?? urlscanAPIKey
        threatIntelBackups = try c.decodeIfPresent([ThreatIntelAccount].self, forKey: .threatIntelBackups) ?? threatIntelBackups
        aiExplanationsEnabled = try c.decodeIfPresent(Bool.self, forKey: .aiExplanationsEnabled) ?? aiExplanationsEnabled
        aiEndpointURL = try c.decodeIfPresent(String.self, forKey: .aiEndpointURL) ?? aiEndpointURL
        aiModel = try c.decodeIfPresent(String.self, forKey: .aiModel) ?? aiModel
        aiProvider = (try? c.decodeIfPresent(AIProvider.self, forKey: .aiProvider)) ?? aiProvider
        aiProviderModels = try c.decodeIfPresent([String: String].self, forKey: .aiProviderModels) ?? aiProviderModels
        alertsClearedAt = try c.decodeIfPresent(Date.self, forKey: .alertsClearedAt)
        notificationsEnabled = try c.decodeIfPresent(Bool.self, forKey: .notificationsEnabled) ?? notificationsEnabled
        notifyOnPrompts = try c.decodeIfPresent(Bool.self, forKey: .notifyOnPrompts) ?? notifyOnPrompts
        notifyOnThreats = try c.decodeIfPresent(Bool.self, forKey: .notifyOnThreats) ?? notifyOnThreats
        notifyOnDevices = try c.decodeIfPresent(Bool.self, forKey: .notifyOnDevices) ?? notifyOnDevices
        windowStaysOnTop = try c.decodeIfPresent(Bool.self, forKey: .windowStaysOnTop) ?? windowStaysOnTop
        monitorShortcut = try c.decodeIfPresent(Bool.self, forKey: .monitorShortcut) ?? monitorShortcut
        panelShortcut = (try? c.decodeIfPresent(PanelShortcut.self, forKey: .panelShortcut)) ?? panelShortcut
        keepDailyBackups = try c.decodeIfPresent(Bool.self, forKey: .keepDailyBackups) ?? keepDailyBackups
        reportSchedule = try c.decodeIfPresent(ReportSchedule.self, forKey: .reportSchedule) ?? reportSchedule
        reportFolderBookmark = try c.decodeIfPresent(Data.self, forKey: .reportFolderBookmark)
        reportLastRun = try c.decodeIfPresent(Date.self, forKey: .reportLastRun)
        notifyOnProfileSwitch = try c.decodeIfPresent(Bool.self, forKey: .notifyOnProfileSwitch) ?? notifyOnProfileSwitch
        notifyOnSyncOffers = try c.decodeIfPresent(Bool.self, forKey: .notifyOnSyncOffers) ?? notifyOnSyncOffers
        notifyOnTimeouts = try c.decodeIfPresent(Bool.self, forKey: .notifyOnTimeouts) ?? notifyOnTimeouts
        notifyOnListFailures = try c.decodeIfPresent(Bool.self, forKey: .notifyOnListFailures) ?? notifyOnListFailures
        notifyOnSilentDecisions = try c.decodeIfPresent(Bool.self, forKey: .notifyOnSilentDecisions) ?? notifyOnSilentDecisions
        settingsEditingProtected = try c.decodeIfPresent(Bool.self, forKey: .settingsEditingProtected) ?? settingsEditingProtected
        hasCompletedOnboarding = try c.decodeIfPresent(Bool.self, forKey: .hasCompletedOnboarding) ?? hasCompletedOnboarding
        learningUntil = try c.decodeIfPresent(Date.self, forKey: .learningUntil)
        learningReviewSince = try c.decodeIfPresent(Date.self, forKey: .learningReviewSince)
        shortcutsMayLowerProtection = try c.decodeIfPresent(Bool.self, forKey: .shortcutsMayLowerProtection) ?? shortcutsMayLowerProtection
        shortcutsMayReadConnections = try c.decodeIfPresent(Bool.self, forKey: .shortcutsMayReadConnections) ?? shortcutsMayReadConnections
        widgetsEnabled = try c.decodeIfPresent(Bool.self, forKey: .widgetsEnabled) ?? widgetsEnabled
        dnsProtectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .dnsProtectionEnabled) ?? dnsProtectionEnabled
        dnsAppResolvers = try c.decodeIfPresent([String].self, forKey: .dnsAppResolvers) ?? dnsAppResolvers
        dnsUpstreamURL = try c.decodeIfPresent(String.self, forKey: .dnsUpstreamURL) ?? dnsUpstreamURL
        dnsBlockedSuffixes = try c.decodeIfPresent([String].self, forKey: .dnsBlockedSuffixes) ?? dnsBlockedSuffixes
        dnsOverrides = try c.decodeIfPresent([String].self, forKey: .dnsOverrides) ?? dnsOverrides
        dnsSinkholeAddress = try c.decodeIfPresent(String.self, forKey: .dnsSinkholeAddress) ?? dnsSinkholeAddress
        dnsBlockedTypes = try c.decodeIfPresent([Int].self, forKey: .dnsBlockedTypes) ?? dnsBlockedTypes
        syslogTarget = try c.decodeIfPresent(String.self, forKey: .syslogTarget) ?? syslogTarget
        dnsSinkholeBlocklists = try c.decodeIfPresent(Bool.self, forKey: .dnsSinkholeBlocklists) ?? dnsSinkholeBlocklists
        detonationAnalyzerPath = try c.decodeIfPresent(String.self, forKey: .detonationAnalyzerPath) ?? detonationAnalyzerPath
        commandLineMayChange = try c.decodeIfPresent(Bool.self, forKey: .commandLineMayChange) ?? commandLineMayChange
        commandLineEnabled = try c.decodeIfPresent(Bool.self, forKey: .commandLineEnabled) ?? commandLineEnabled
        syslogFormat = try c.decodeIfPresent(SyslogFormat.self, forKey: .syslogFormat) ?? syslogFormat
        syslogTransport = (try? c.decodeIfPresent(SyslogTransport.self, forKey: .syslogTransport)) ?? syslogTransport
        syslogPinnedSHA256 = try c.decodeIfPresent(String.self, forKey: .syslogPinnedSHA256) ?? syslogPinnedSHA256
        syslogAuditRecords = try c.decodeIfPresent(Bool.self, forKey: .syslogAuditRecords) ?? syslogAuditRecords
        markAutoRulesUnapproved = try c.decodeIfPresent(Bool.self, forKey: .markAutoRulesUnapproved) ?? markAutoRulesUnapproved
        attackPatternAutoBlockEnabled = try c.decodeIfPresent(Bool.self, forKey: .attackPatternAutoBlockEnabled) ?? attackPatternAutoBlockEnabled
        attackPatternAutoBlockTTLMinutes = try c.decodeIfPresent(Int.self, forKey: .attackPatternAutoBlockTTLMinutes) ?? attackPatternAutoBlockTTLMinutes
        autoLockdownOnCritical = try c.decodeIfPresent(Bool.self, forKey: .autoLockdownOnCritical) ?? autoLockdownOnCritical
        webhookURL = try c.decodeIfPresent(String.self, forKey: .webhookURL) ?? webhookURL
        webhookTelegramChatID = try c.decodeIfPresent(String.self, forKey: .webhookTelegramChatID) ?? webhookTelegramChatID
        tripwireCanariesEnabled = try c.decodeIfPresent(Bool.self, forKey: .tripwireCanariesEnabled) ?? tripwireCanariesEnabled
        tripwireCanaryLocation = (try? c.decodeIfPresent(CanaryLocation.self, forKey: .tripwireCanaryLocation)) ?? tripwireCanaryLocation
        honeyPortEnabled = try c.decodeIfPresent(Bool.self, forKey: .honeyPortEnabled) ?? honeyPortEnabled
        spoofDetectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .spoofDetectionEnabled) ?? spoofDetectionEnabled
        captureAccessMode = (try? c.decodeIfPresent(CaptureAccessMode.self, forKey: .captureAccessMode)) ?? captureAccessMode
        captureAccessRules = (try? c.decodeIfPresent([CaptureAccessRule].self, forKey: .captureAccessRules)) ?? captureAccessRules
        updatesDoHList = try c.decodeIfPresent(Bool.self, forKey: .updatesDoHList) ?? updatesDoHList
        alertsIgnoredKinds = try c.decodeIfPresent([String].self, forKey: .alertsIgnoredKinds) ?? alertsIgnoredKinds
        alertsIgnoredHosts = try c.decodeIfPresent([String].self, forKey: .alertsIgnoredHosts) ?? alertsIgnoredHosts
        volumeBaselineEnabled = try c.decodeIfPresent(Bool.self, forKey: .volumeBaselineEnabled) ?? volumeBaselineEnabled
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
