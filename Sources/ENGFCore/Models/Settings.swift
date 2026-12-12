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
    public var showDockIcon: Bool = false
    public var launchAtLogin: Bool = false
    public var showAlerts: Bool = true
    public var playAlertSound: Bool = false
    public var historyRetentionDays: Int = 90
    public var switchProfilesAutomatically: Bool = true
    public var showLocations: Bool = true
    public var ratesInBits: Bool = false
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
    public var alertTimeout: Int = 120
    public var allowUnanswered: Bool = false
    public var readServerNames: Bool = false
    public var helpersAnyProgram: Bool = false
    public var vpnKillSwitch: Bool = false
    public var ruleSyncFolders: [String] = []
    public var ruleSyncID: String = ""
    public var ruleSyncIncludesSettings = false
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
    public var settingsEditingProtected: Bool = false
    public var hasCompletedOnboarding: Bool = false
    public var learningUntil: Date?
    public var learningReviewSince: Date?
    public var shortcutsMayLowerProtection: Bool = false
    public var shortcutsMayReadConnections: Bool = false
    public var dnsProtectionEnabled: Bool = false
    public var dnsUpstreamURL: String = ""
    public var dnsBlockedSuffixes: [String] = []
    public var dnsBlockedTypes: [Int] = []
    public var dnsOverrides: [String] = []
    public var dnsSinkholeAddress: String = ""
    public var syslogTarget: String = ""
    public var dnsSinkholeBlocklists: Bool = false
    public var detonationAnalyzerPath: String = ""
    public var commandLineEnabled: Bool = false
    public var syslogFormat: SyslogFormat = .rfc3164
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
    public var spoofDetectionEnabled: Bool = true

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case showMenuBarIcon, menuBarItem, showDockIcon, launchAtLogin, showAlerts, playAlertSound, historyRetentionDays
        case switchProfilesAutomatically, showLocations, monitorHidesListening, keepAlertsMinimized, appNotes, monitorHidesLoopback, defaultAlertScope, defaultAlertRemember, resolveHostNames, lookUpPorts
        case allowIncomingFromLocalNetwork, updateCityDatabaseMonthly, homeLocationSource, pinnedHomeLocation
        case updateCountryDatabaseMonthly
        case askBeforeQuitting
        case ratesInBits, reviewsAIRequests
        case autoUpdateBlocklists
        case alertTimeout, allowUnanswered, readServerNames, helpersAnyProgram, vpnKillSwitch
        case ruleSyncFolders, ruleSyncID, ruleSyncIncludesSettings, hostsGuardEnabled
        case checkNewAddressesAutomatically
        case threatIntelProvider, threatIntelAPIKey, threatIntelBaseURL, shodanAPIKey, censysToken, censysOrganizationID, urlscanAPIKey, threatIntelBackups, abuseIPDBDailyLimit
        case aiExplanationsEnabled, aiEndpointURL, aiModel, aiProvider, aiProviderModels, alertsClearedAt
        case notificationsEnabled, notifyOnPrompts, notifyOnThreats, notifyOnDevices
        case settingsEditingProtected, hasCompletedOnboarding, learningUntil, learningReviewSince, shortcutsMayLowerProtection, shortcutsMayReadConnections
        case dnsProtectionEnabled, dnsUpstreamURL, dnsBlockedSuffixes, dnsOverrides, dnsSinkholeAddress, dnsBlockedTypes, syslogTarget, syslogFormat, dnsSinkholeBlocklists, detonationAnalyzerPath, commandLineEnabled, markAutoRulesUnapproved,
             attackPatternAutoBlockEnabled, attackPatternAutoBlockTTLMinutes, autoLockdownOnCritical,
             webhookURL, webhookTelegramChatID
        case tripwireCanariesEnabled, tripwireCanaryLocation, honeyPortEnabled, spoofDetectionEnabled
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
        historyRetentionDays = try c.decodeIfPresent(Int.self, forKey: .historyRetentionDays) ?? historyRetentionDays
        switchProfilesAutomatically = try c.decodeIfPresent(Bool.self, forKey: .switchProfilesAutomatically) ?? switchProfilesAutomatically
        showLocations = try c.decodeIfPresent(Bool.self, forKey: .showLocations) ?? showLocations
        ratesInBits = try c.decodeIfPresent(Bool.self, forKey: .ratesInBits) ?? ratesInBits
        reviewsAIRequests = try c.decodeIfPresent(Bool.self, forKey: .reviewsAIRequests) ?? reviewsAIRequests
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
        alertTimeout = try c.decodeIfPresent(Int.self, forKey: .alertTimeout) ?? alertTimeout
        allowUnanswered = try c.decodeIfPresent(Bool.self, forKey: .allowUnanswered) ?? allowUnanswered
        readServerNames = try c.decodeIfPresent(Bool.self, forKey: .readServerNames) ?? readServerNames
        helpersAnyProgram = try c.decodeIfPresent(Bool.self, forKey: .helpersAnyProgram) ?? helpersAnyProgram
        vpnKillSwitch = try c.decodeIfPresent(Bool.self, forKey: .vpnKillSwitch) ?? vpnKillSwitch
        ruleSyncFolders = try c.decodeIfPresent([String].self, forKey: .ruleSyncFolders) ?? ruleSyncFolders
        ruleSyncID = try c.decodeIfPresent(String.self, forKey: .ruleSyncID) ?? ruleSyncID
        ruleSyncIncludesSettings = try c.decodeIfPresent(Bool.self, forKey: .ruleSyncIncludesSettings) ?? ruleSyncIncludesSettings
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
        settingsEditingProtected = try c.decodeIfPresent(Bool.self, forKey: .settingsEditingProtected) ?? settingsEditingProtected
        hasCompletedOnboarding = try c.decodeIfPresent(Bool.self, forKey: .hasCompletedOnboarding) ?? hasCompletedOnboarding
        learningUntil = try c.decodeIfPresent(Date.self, forKey: .learningUntil)
        learningReviewSince = try c.decodeIfPresent(Date.self, forKey: .learningReviewSince)
        shortcutsMayLowerProtection = try c.decodeIfPresent(Bool.self, forKey: .shortcutsMayLowerProtection) ?? shortcutsMayLowerProtection
        shortcutsMayReadConnections = try c.decodeIfPresent(Bool.self, forKey: .shortcutsMayReadConnections) ?? shortcutsMayReadConnections
        dnsProtectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .dnsProtectionEnabled) ?? dnsProtectionEnabled
        dnsUpstreamURL = try c.decodeIfPresent(String.self, forKey: .dnsUpstreamURL) ?? dnsUpstreamURL
        dnsBlockedSuffixes = try c.decodeIfPresent([String].self, forKey: .dnsBlockedSuffixes) ?? dnsBlockedSuffixes
        dnsOverrides = try c.decodeIfPresent([String].self, forKey: .dnsOverrides) ?? dnsOverrides
        dnsSinkholeAddress = try c.decodeIfPresent(String.self, forKey: .dnsSinkholeAddress) ?? dnsSinkholeAddress
        dnsBlockedTypes = try c.decodeIfPresent([Int].self, forKey: .dnsBlockedTypes) ?? dnsBlockedTypes
        syslogTarget = try c.decodeIfPresent(String.self, forKey: .syslogTarget) ?? syslogTarget
        dnsSinkholeBlocklists = try c.decodeIfPresent(Bool.self, forKey: .dnsSinkholeBlocklists) ?? dnsSinkholeBlocklists
        detonationAnalyzerPath = try c.decodeIfPresent(String.self, forKey: .detonationAnalyzerPath) ?? detonationAnalyzerPath
        commandLineEnabled = try c.decodeIfPresent(Bool.self, forKey: .commandLineEnabled) ?? commandLineEnabled
        syslogFormat = try c.decodeIfPresent(SyslogFormat.self, forKey: .syslogFormat) ?? syslogFormat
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
        alertsIgnoredKinds = try c.decodeIfPresent([String].self, forKey: .alertsIgnoredKinds) ?? alertsIgnoredKinds
        alertsIgnoredHosts = try c.decodeIfPresent([String].self, forKey: .alertsIgnoredHosts) ?? alertsIgnoredHosts
        volumeBaselineEnabled = try c.decodeIfPresent(Bool.self, forKey: .volumeBaselineEnabled) ?? volumeBaselineEnabled
    }
}
