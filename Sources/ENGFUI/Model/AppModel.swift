import Foundation
import AppKit
import Observation
import ENGFCore
import os

@MainActor @Observable
public final class AppModel {

    public internal(set) var rules: [Rule] {
        get { access(keyPath: \.rules); return storedRules }
        set {
            let old = storedRules
            ruleIndex = nil
            withMutation(keyPath: \.rules) { storedRules = newValue }
            publishCounts()
            guard !old.elementsEqual(storedRules, by: { $0.differsOnlyInStatistics(from: $1) }) else { return }
            analysisRevision &+= 1
            replaceInOrder(rulesChangingAutomaticSection(from: old))
            reconcileOrder()
        }
    }
    @ObservationIgnored private var storedRules: [Rule] = []
    @ObservationIgnored private var ruleIndex: [UUID: Int]?
    @ObservationIgnored var ruleLookup: (revision: Int, list: RuleList, counts: [AppIdentity: Int])?
    public private(set) var statisticsRevision = 0
    public internal(set) var clockMinute = 0
    public internal(set) var ruleTraffic: [UUID: RuleTraffic] = [:]
    var trafficLists = TrafficListMembers()

    func index(ofRule id: UUID) -> Int? {
        let rules = rules
        if ruleIndex == nil {
            ruleIndex = Dictionary(rules.enumerated().map { ($1.id, $0) }, uniquingKeysWith: { first, _ in first })
        }
        return ruleIndex?[id]
    }

    func recordMatches(ofRules matches: [UUID: (count: Int, at: Date)], ofBlocklists counts: [UUID: Int]) {
        for (id, match) in matches {
            guard let i = index(ofRule: id) else { continue }
            storedRules[i].matchCount += match.count
            storedRules[i].lastMatchedAt = max(storedRules[i].lastMatchedAt ?? match.at, match.at)
            dirtyRuleIDs.insert(id)
        }
        for i in storedBlocklists.indices {
            guard let count = counts[storedBlocklists[i].id] else { continue }
            storedBlocklists[i].blockedToday += count
            dirtyBlocklistIDs.insert(storedBlocklists[i].id)
        }
        statisticsRevision &+= 1
        publishCounts()
    }

    @ObservationIgnored var ruleActivities: [UUID: RuleActivity] = [:]
    public internal(set) var cellMinute = 0
    public internal(set) var groups: [RuleGroup] = [] {
        didSet {
            analysisRevision &+= 1
            reconcileOrder()
        }
    }
    public internal(set) var endedRules: [Rule] = []
    public internal(set) var appGroups: [AppGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var hostGroups: [HostGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var portGroups: [PortGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var schedules: [Schedule] = [] { didSet { analysisRevision &+= 1 } }
    @ObservationIgnored var persistenceClosed = false
    @ObservationIgnored var storeUnreadable = false
    @ObservationIgnored var rowsSkippedAtLoad = false
    @ObservationIgnored var heldOrderIDs: Set<UUID> = []
    @ObservationIgnored var openSchedules: Set<UUID> = []
    public internal(set) var hostsProfiles: [HostsProfile] = []
    var hostsOriginal: String?
    public internal(set) var hostsApplying = false
    public internal(set) var hostsCanWrite = false
    @ObservationIgnored var hostsPath = "/etc/hosts"
    @ObservationIgnored var hostsPrivilegedRun: CaptureCenter.Runner = CaptureCenter.privilegedRun
    @ObservationIgnored var hostsRestores: [Date] = []
    public internal(set) var hostsRevision = 0
    public internal(set) var portIntel: [UInt16: PortIntel] = [:]
    public internal(set) var portIntelBusy: Set<UInt16> = []
    public internal(set) var portIntelFailed: Set<UInt16> = []
    var scheduledProfileID: UUID?
    @ObservationIgnored var profileNetwork: String?
    public internal(set) var ruleSeparators: [RuleSeparator] = [] {
        didSet {
            reconcileOrder()
            guard suspension(of: oldValue) != suspension(of: ruleSeparators) else { return }
            analysisRevision &+= 1
            if isLoaded { pushConfiguration() }
        }
    }
    public internal(set) var evaluationOrder: [UUID]? {
        didSet {
            guard evaluationOrder != oldValue else { return }
            analysisRevision &+= 1
            guard isLoaded else { return }
            if let order = evaluationOrder, case let settled = sinkingKept(order), settled != order {
                evaluationOrder = settled
                return
            }
            let json = evaluationOrder.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
            persist(.setting(StoreKey.evaluationOrder, json ?? ""))
            pushConfiguration()
        }
    }
    var savedOrder: [UUID]? {
        didSet {
            guard isLoaded, savedOrder != oldValue else { return }
            let json = savedOrder.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
            persist(.setting(StoreKey.savedEvaluationOrder, json ?? ""))
        }
    }
    var orderHistory: [OrderSnapshot] = []
    var separatorPlaces: [UUID: UUID] = [:]
    @ObservationIgnored var extraRuns: [String: Date] = [:]
    @ObservationIgnored var newRuleAnchor: UUID?
    public internal(set) var profiles: [Profile] = [] {
        didSet {
            if isLoaded, profiles != oldValue { noteConfigurationChange(.profiles) }
            if isLoaded, noVPNProfile(in: oldValue) != noVPNProfile { pushConfiguration() }
        }
    }
    public internal(set) var blocklists: [Blocklist] {
        get { access(keyPath: \.blocklists); return storedBlocklists }
        set {
            withMutation(keyPath: \.blocklists) { storedBlocklists = newValue }
            publishCounts()
            reconcileOrder()
        }
    }
    @ObservationIgnored private var storedBlocklists: [Blocklist] = []
    public internal(set) var connections: ConnectionList = []
    @ObservationIgnored let totals = ConnectionTotals()
    @ObservationIgnored var isTotalled = false
    public internal(set) var recording: AppRecording?
    public var finishedRecording: AppRecordingReport?
    public var pendingAlerts: [PendingAlert] { alertQueue?.alerts ?? [] }
    public var alertIndex: Int { alertQueue?.currentIndex ?? 0 }

    public var captures: CaptureCenter {
        if let captureCenter { return captureCenter }
        let base = store.url?.deletingLastPathComponent()
            ?? FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        let center = CaptureCenter(directory: base.appendingPathComponent("Captures"))
        center.onRulesChanged = { [weak self] in
            guard let self, self.settings.inspectionEnabled, self.settings.inspectionUsesImportedRules else { return }
            self.pushConfiguration()
        }
        captureCenter = center
        return center
    }
    @ObservationIgnored private var captureCenter: CaptureCenter?
    @ObservationIgnored var inspectionCache: (key: InspectionCacheKey, value: InspectionSettings)?

    @ObservationIgnored var pendingLog: [LogEntry] = []
    @ObservationIgnored var hiddenFlowIDs: [String: String] = [:]
    @ObservationIgnored var checkedPrograms: Set<String> = []
    @ObservationIgnored var changedPrograms: Set<String> = []
    @ObservationIgnored var programCodeHashes: (String) -> Set<String> = AppIdentityResolver.codeHashes(executablePath:)
    @ObservationIgnored var logFilterWrite: Task<Void, Never>?
    public internal(set) var logRevision = 0


    public internal(set) var status: FilterStatus = .unavailable(reason: "Filter extension not installed")
    public internal(set) var filterEnabled = true
    public internal(set) var monitorOnly = false
    public var vpnServers: [VPNServer] = []
    @ObservationIgnored var suggestionIDs: Set<UUID> = []
    @ObservationIgnored var suggestedKeys: Set<String> = []
    public internal(set) var pause: FilterPause?
    public internal(set) var lockdown = false
    public internal(set) var settingsUnlocked = false
    @ObservationIgnored var relockTask: Task<Void, Never>?
    @ObservationIgnored var screenObservers: [any NSObjectProtocol] = []
    public internal(set) var mode: OperatingMode = .alert
    public internal(set) var denyAllRuleID: UUID?
    public internal(set) var activeProfileID: UUID?
    public internal(set) var network = NetworkContext()
    public internal(set) var profileNetworks: [UUID: Set<NetworkSignature>] = [:]
    public internal(set) var homeLocation: GeoLocation?
    public var worldMap: WorldMap = .empty
    public var countryFlags: CountryFlagLibrary = .empty
    public internal(set) var detailedWorldMap: WorldMap?
    @ObservationIgnored public var detailedWorldMapURL: URL?
    @ObservationIgnored var detailedWorldMapLoading = false
    @ObservationIgnored public var onSettingsChanged: ((AppSettings) -> Void)?
    public internal(set) var geoDatabase: GeoIPLibrary.Info?
    public internal(set) var cityDatabaseActivity: CityDatabaseActivity = .idle
    public internal(set) var cityDatabaseUpdateError: String?
    public internal(set) var blocklistUpdateError: String?
    public internal(set) var homeLocationState: HomeLocatorState?
    public func setRegionHomeLocation(_ location: GeoLocation?) {
        regionHomeLocation = location
        refreshHomeLocation()
    }
    public internal(set) var settings = AppSettings() {
        didSet { if settings.unusedRuleDays != oldValue.unusedRuleDays { analysisRevision &+= 1 }
            if settings.ratesInBits != oldValue.ratesInBits { Formatting.setRatesInBits(settings.ratesInBits) }
            if settings.appearance != oldValue.appearance { onAppearanceChanged?(settings.appearance) }
            if settings.updatesDoHList, !oldValue.updatesDoHList { refreshDoHListIfDue() } }
    }


    public internal(set) var liveInRate: Double = 0
    public internal(set) var menuBarInRate: Double = 0
    public internal(set) var menuBarOutRate: Double = 0
    public internal(set) var liveOutRate: Double = 0
    public internal(set) var appRates: [String: Double] = [:]
    @ObservationIgnored var ruleRates: [UUID: RuleRate] = [:]
    public internal(set) var flowRates: [String: RuleRate] = [:]
    public internal(set) var flowHistory: [String: [RuleRate]] = [:]
    @ObservationIgnored var flowHistoryRecorder = FlowHistory()
    public internal(set) var speedHistory: [RatePoint] = []
    public internal(set) var isEditingWidgets = false
    public internal(set) var isBlockedFlashing = false
    @ObservationIgnored var blockedSinceTick = false
    @ObservationIgnored var audience = Audience.window
    @ObservationIgnored var currentAudience: () -> Audience = { .window }
    @ObservationIgnored var audienceObservers: [NSObjectProtocol] = []
    var shownAgain = 0
    @ObservationIgnored var itemInterval = IntervalRate()
    @ObservationIgnored let flowTraffic = FlowTraffic()
    @ObservationIgnored public internal(set) var flowTrafficSince: Date?
    @ObservationIgnored var flowCountsSince: Date?
    @ObservationIgnored public internal(set) var ledger = TrafficLedger() { didSet { dataVersion &+= 1 } }
    let linkQuality = LinkQualityMonitor()
    public internal(set) var trafficRevision = 0
    public internal(set) var similarAnswer: SimilarAnswer?
    public internal(set) var wifiNameAccess: WiFiNameAccess = .notDetermined
    public internal(set) var loginItemStatus: LoginItemStatus = .disabled
    var notificationAccess: NotificationAccess = .notDetermined
    public internal(set) var appleServicesOfferPending = false
    public internal(set) var trackerListOfferPending = false
    public internal(set) var networkFallbackOfferPending = false
    public internal(set) var unknownNetworkQuestion: UnknownNetworkQuestion?
    @ObservationIgnored var networksNotAskedAgain: Set<NetworkSignature> = []
    @ObservationIgnored var profileBeforeVPN: UUID?
    @ObservationIgnored var profileBeforeVPNPlace: NetworkContext?
    @ObservationIgnored var networkFallbackOfferAnswered = false
    public internal(set) var signatureLookupPending = false
    @ObservationIgnored var routerMismatchRaised: Set<String> = []
    public internal(set) var isFreshInstall = false
    @ObservationIgnored var hasReadSettings = false
    public var isLearningReviewShown = false
    public internal(set) var refreshingBlocklistIDs: Set<UUID> = []
    @ObservationIgnored public var trackerCatalog: TrackerCatalog = .empty { didSet { isTotalled = false } }


    public var route: Route = .networkMonitor {
        didSet { paneRoutes[.holding(route)] = route }
    }
    @ObservationIgnored private var paneRoutes: [SidebarPane: Route] = [:]
    public var searchText = "" {
        didSet { if searchText.isEmpty, ruleSearchScope != .all { ruleSearchScope = .all } }
    }
    public var ruleSearchScope = RuleSearchScope.all
    public var searchFocusToken = 0
    public var alertPanelRequest = 0
    public var selectedConnectionID: String?
    public var selectedRuleID: UUID?
    var rulesScope: RulesScope = .all
    var applicationsGroupID: UUID?
    var effectiveRulesScope: RulesScope {
        if case .group(let id) = rulesScope, group(id: id) == nil { return .all }
        return rulesScope
    }
    func show(pane: SidebarPane) {
        guard SidebarPane.holding(route) != pane else { return }
        route = paneRoutes[pane] ?? pane.firstRoute
    }
    public var selectedProfileID: UUID?
    public var selectedBlocklistID: UUID?
    public var selectedCountryCode: String? {
        didSet { if selectedCountryCode != oldValue { selectedCityID = nil } }
    }
    public var selectedCityID: String?
    public var monitorRange: TrafficRange = .h1 {
        didSet { monitorSpan = nil }
    }
    var monitorSpan: DateInterval?
    public var monitorFilter = MonitorFilter()
    var viewScope = ViewScope()
    public var monitorConditionEditor: MonitorCondition?
    public var monitorGrouping: ConnectionGrouping = .apps
    public var monitorShowsInterface = true
    public var monitorShowsHistory = false
    public var monitorFocusApp: AppRef? = nil
    var monitorFocusSeparator: UUID? = nil
    var monitorFocusRule: UUID? = nil
    public var monitorExpanded: Set<String> = []
    public var ruleEditorRequest: RuleEditorRequest?
    public var lastError: ModelError?
    var unsignedLibraryFindings: [UUID: [String]] = [:]
    @ObservationIgnored var accessPolicies: [String: InternetAccessPolicySet?] = [:]
    var accessPolicyRevision = 0
    public internal(set) var networkDNSUntil: Date?
    @ObservationIgnored var networkDNSExpiry: Task<Void, Never>?
    var ruleHistory = RuleHistory()
    @ObservationIgnored var isRestoringRules = false
    public internal(set) var isOnCall = false
    @ObservationIgnored var callTracker = CallTracker()
    @ObservationIgnored var profileBeforeCall: UUID?
    @ObservationIgnored var callProfileUsed: UUID?
    @ObservationIgnored var isReadingMicrophone = false
    @ObservationIgnored var syncTombstones: [RulesArchive.Tombstone] = []
    @ObservationIgnored var syncDismissed: [String: String] = [:]
    @ObservationIgnored var syncSealedSeen: [String: Date] = [:]
    @ObservationIgnored public var syncKeyStore: any FeedCredentialStore = InMemoryFeedCredentialStore()
    @ObservationIgnored var cachedSyncIdentity: Any?
    @ObservationIgnored var lastSealedSync: (archive: RulesArchive, recipients: [String], folders: [String])?
    @ObservationIgnored var cachedSyncCardValue: SyncCard?
    public internal(set) var syncOfferCount = 0
    @ObservationIgnored var announcedSyncOffers: Set<String> = []
    public var blocklistSubscribeRequested = false
    public internal(set) var stagedBlocklistUpdates: [UUID: StagedBlocklistSummary] = [:]
    public var reviewedBlocklistID: UUID?
    @ObservationIgnored let stagedStore: PendingBlocklistStore
    public var isProblemReportShown = false
    @ObservationIgnored var ruleSyncTask: Task<Void, Never>?
    var ruleSyncProblem: String?
    public internal(set) var isLoaded = false
    @ObservationIgnored public var windowOpener: (@MainActor () -> Void)?
    public var panelShortcutProblem: String?
    @ObservationIgnored var settingsOpener: (@MainActor () -> Void)?
    var settingsSectionRequest: String?
    @ObservationIgnored public var openWindowByID: (@MainActor (String) -> Void)?
    @ObservationIgnored public var ruleEditorOpener: (@MainActor () -> Void)?
    @ObservationIgnored public var softwareUpdater: (any SoftwareUpdater)?
    @ObservationIgnored public var uninstaller: (any AppUninstaller)?
    @ObservationIgnored public var systemDNS: (any SystemDNSController)?
    public internal(set) var systemDNSState: SystemDNSState = .none


    @ObservationIgnored let backend: (any FilterBackend)?
    @ObservationIgnored let evaluator: (any RuleEvaluating)?
    @ObservationIgnored let geoIP: (any GeoIPResolving)?
    @ObservationIgnored var geoLibrary: GeoIPLibrary?
    @ObservationIgnored var cityDownload: Task<Void, Never>?
    @ObservationIgnored var lastCityUpdateCheck: Date?
    @ObservationIgnored var lastCountryUpdateCheck: Date?
    @ObservationIgnored let ownerDatabase = NetworkOwnerDatabase()
    @ObservationIgnored var processPath: (Int32) -> String? = { AppIdentityResolver.executablePath(pid: $0) }
    @ObservationIgnored var stopProcess: (Int32, Bool) -> Bool = { AppModel.stop(pid: $0, force: $1) }
    @ObservationIgnored var reverseLookup: @Sendable (String) async -> String? = { await ReverseDNS.lookup(ip: $0) }
    @ObservationIgnored var countryDownload: Task<Void, Never>?
    @ObservationIgnored var fetchCountryDatabase: @Sendable (URL, String?) async throws -> Void = { folder, month in
        _ = try await CityDatabase.download(into: folder, edition: .country, onlyMonth: month)
        _ = try await CityDatabase.download(into: folder, edition: .asn, onlyMonth: month)
    }
    @ObservationIgnored public var onCountryDatabaseChanged: ((URL?) -> Void)? {
        didSet { onCountryDatabaseChanged?(geoLibrary?.countryDatabaseURL) }
    }
    public internal(set) var countryDatabaseError: String?
    public internal(set) var countryDatabaseDate: Date?
    @ObservationIgnored var subscriptionUpdates: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored public var feedCredentials: any FeedCredentialStore = InMemoryFeedCredentialStore()
    @ObservationIgnored var lastSubscriptionFailure: [UUID: Date] = [:]
    @ObservationIgnored var threatIntelFetcher = ThreatIntelFetcher()
    @ObservationIgnored var threatIntelChecks: [String: Task<Void, Never>] = [:]
    @ObservationIgnored var threatIntelSchedule = ThreatIntelSchedule()
    var threatIntelCache = ThreatIntelCache()
    @ObservationIgnored var lanRefreshInFlight = false
    @ObservationIgnored var aiExplainer = AlertExplainer()
    @ObservationIgnored var aiRequestReview: ((AIRequest) -> Bool)?
    @ObservationIgnored var aiCredentials: any FeedCredentialStore = InMemoryFeedCredentialStore()
    @ObservationIgnored var intelCredentials: (any FeedCredentialStore)?
    var aiKeyed: Set<AIProvider> = []
    var aiModelChoices: [AIProvider: [String]] = [:]
    var aiModelProblem: String?
    public var threatVerdicts: [String: ThreatIntelVerdict] = [:]
    public var virusTotalReports: [String: VirusTotalReport] = [:]
    public var virusTotalBusy: Set<String> = []
    public var reputationAnswers: [String: [ThreatIntelProvider: ThreatIntelVerdict]] = [:]
    public var reputationBusy: Set<String> = []
    public var shodanReports: [String: ShodanReport] = [:]
    public var shodanBusy: Set<String> = []
    public var shodanProblems: [String: String] = [:]
    public var censysReports: [String: CensysReport] = [:]
    public var censysBusy: Set<String> = []
    public var censysProblems: [String: String] = [:]
    public var urlscanReports: [String: UrlscanReport] = [:]
    public var urlscanBusy: Set<String> = []
    public var urlscanProblems: [String: String] = [:]
    public var trancoRanks: [String: TrancoRank] = [:]
    public var trancoBusy: Set<String> = []
    public var trancoProblems: [String: String] = [:]
    public var virusTotalProblems: [String: String] = [:]
    public var aiExplanations: [String: String] = [:]
    public var aiRecommendations: [String: AIRecommendation] = [:]
    var aiHeardChecks: [String: [String]] = [:]
    public var aiBusyIDs: Set<String> = []
    public var resolvedHosts: [String: String] = [:]
    public internal(set) var savedSearches: [SavedSearch] = []
    public internal(set) var recentSearches: [String] = []
    @ObservationIgnored var searchDefaults: UserDefaults?
    @ObservationIgnored var searchValueCache: [ConnectionQuery.Field: (isMonitor: Bool, at: Date, values: [ConnectionQuery.Candidate])] = [:]
    static let searchValueLifetime: TimeInterval = 5
    @ObservationIgnored var namesInFlight: Set<String> = []
    public internal(set) var listeningSockets: [ListeningSocket] = []
    @ObservationIgnored public var listeningScanner: (@Sendable () async -> [ListeningSocket])?
    @ObservationIgnored public var dnsLogReader: (@Sendable () async -> DNSLogSnapshot?)?
    @ObservationIgnored public var dnsLogClearer: (@Sendable () -> Void)?
    @ObservationIgnored public var neighbourScanner: (@Sendable () async -> [Neighbour]?)?
    public internal(set) var neighbourTableHidden = false
    @ObservationIgnored public var layer2Scanner: (@Sendable () async -> [LanFinding])?
    public internal(set) var isScanningLAN = false
    @ObservationIgnored var ownAddresses: Set<IPAddress> = []
    public internal(set) var securityAlerts: [SecurityAlert] = []
    public internal(set) var securityAudit: SecurityAudit?
    public internal(set) var privacyScore: PrivacyScore?
    @ObservationIgnored var killChain = KillChainCorrelator()
    @ObservationIgnored var killChainFed: [String: Date] = [:]
    @ObservationIgnored var flowDNA = FlowDNAStore()
    @ObservationIgnored var presence = PresenceGate()
    public internal(set) var aiSeenContacts: Set<String> = []
    @ObservationIgnored var volumeBaselines: [String: TrafficBaseline] = [:]
    @ObservationIgnored var baselineLastBucket: Int = 0
    @ObservationIgnored var volumeDeviationAlerted: Set<String> = []
    @ObservationIgnored var dataLimitedApps: [AppRef] = []
    @ObservationIgnored var dataLimitSeen: [String: (day: Int, level: DataLimitLevel)] = [:]
    @ObservationIgnored var dataLimitSeeded = false
    @ObservationIgnored var dnsLookupWatch = DNSLookupWatch()
    @ObservationIgnored var dnsLookupPolledAt = Date.distantPast
    @ObservationIgnored var dnsLookupReading = false
    var localServices: [LocalService] = []
    var localSockets: [LocalSocket] = []
    var mcpServers: [MCPServer] = []
    var runningMCP: Set<String> = []
    var seenClients: [String: [String: Date]] = [:]
    var modelAnswers: [String: LocalModelProbe.Answer] = [:]
    var alertFeedback = AlertFeedbackLedger()
    var findingReviews = FindingReviewLedger()
    var detectionPolicies: [String: DetectionPolicy] = [:]
    @ObservationIgnored var handledReactions: [String: Date] = [:]
    var alertFatigue = AlertFatigue()
    @ObservationIgnored var offenseLedger = OffenseLedger()
    public var customRules = CustomAlertRuleSet()
    public internal(set) var lanDevices: [LanDevice] = []
    @ObservationIgnored var lanBonjour = BonjourWatcher()
    @ObservationIgnored var lanBonjourTask: Task<Void, Never>?
    @ObservationIgnored var lanBaseline = LanBaselineStore()
    @ObservationIgnored var notifiedNewLANDevices: Set<String> = []
    @ObservationIgnored var patternEngine = PatternEngine()
    @ObservationIgnored var connectionRates = ConnectionRateTracker()
    @ObservationIgnored var rateCursors: [String: PatternFeedCursor] = [:]
    @ObservationIgnored let webhookDispatcher = WebhookDispatcher()
    @ObservationIgnored public var auditLog: AuditLog?
    public var requestedLogCategory: LogCategory?
    public var logCategory = LogCategory.all
    public var networkTool = NetworkTool.dnsBenchmark
    @ObservationIgnored var auditedRules: [UUID: String]?
    @ObservationIgnored var recordedFindings: [String: Date] = [:]
    @ObservationIgnored public var detonationFolder: URL?
    public var handoffs: [String: Handoff] = [:]
    @ObservationIgnored var sentSinkholeDomains: [String] = []
    @ObservationIgnored var sentSinkholeGroups: [DNSListGroup] = []
    @ObservationIgnored var sinkholeLists: SinkholeListNames?
    @ObservationIgnored public var controlSocketPath: String?
    @ObservationIgnored public var widgetPublisher: WidgetPublisher?
    @ObservationIgnored var widgetFileWritten = true
    @ObservationIgnored let widgetActionToken = UUID().uuidString
    @ObservationIgnored var controlServer: ControlServer?
    @ObservationIgnored var isConfirmingRestore = false
    @ObservationIgnored var isOnboardingShown = false
    @ObservationIgnored var confirmControlRestore: @MainActor (SettingsBackup) -> Bool = AppModel.askToRestore
    public var diagnostics: [DiagnosticCheck: DiagnosticOutcome] = [:]
    @ObservationIgnored var testAlertIDs: Set<UUID> = []
    @ObservationIgnored var redundancyIndex: BlocklistIndex?
    @ObservationIgnored var checkIndexes: [BlocklistVersion: BlocklistIndex] = [:]
    @ObservationIgnored var sendSyslog: @Sendable (SyslogTarget, [String]) -> Void = { SyslogForwarder.shared.send($0, $1) }
    public internal(set) var failedUnlocks = FailedUnlockTally()
    public internal(set) var lastConfigurationChange: ConfigurationChange?
    public internal(set) var selfCheckOutcome: SelfIntegrity.Outcome?
    @ObservationIgnored public var selfCheckInputs: (@Sendable () async -> SelfIntegrity.Inputs)?
    @ObservationIgnored var selfIntegrityAlert: SecurityAlert?
    @ObservationIgnored var selfCheckRechecked = false
    public internal(set) var configurationVersions: [ConfigurationSnapshot.Header] = []
    @ObservationIgnored var versionDebouncer = ConfigurationVersionDebouncer()
    @ObservationIgnored var versionTask: Task<Void, Never>?
    @ObservationIgnored var lastVersion: (id: UUID, fingerprint: String)?
    @ObservationIgnored public var configurationSealStore: (any FeedCredentialStore)?
    @ObservationIgnored var closedChangeAlert: SecurityAlert?
    @ObservationIgnored public internal(set) var closedChangeVersionID: UUID?
    @ObservationIgnored public var mcpConfigLoader: (@Sendable () -> [MCPServer])?
    @ObservationIgnored var mcpFingerprints: [String: MCPFingerprint]?
    @ObservationIgnored var mcpCheckedAt = Date.distantPast
    @ObservationIgnored var mcpChecking = false
    public internal(set) var syslogStatus = SyslogStatus()
    @ObservationIgnored var webhookLastDispatch: [String: Date] = [:]
    @ObservationIgnored var patternCursors: [String: PatternFeedCursor] = [:]
    @ObservationIgnored var handledCriticals: [String: Date] = [:]
    @ObservationIgnored var stickyAlerts: [String: SecurityAlert] = [:]
    @ObservationIgnored var canaryMonitor: TripwireMonitor?
    @ObservationIgnored var canaryHome = FileManager.default.homeDirectoryForCurrentUser
    public internal(set) var canaryPaths: [String] = []
    @ObservationIgnored var honeyPort: HoneyPortMonitor?
    public internal(set) var honeyPortListening: UInt16?
    @ObservationIgnored var honeyPortPreferredPort: UInt16 = HoneyPortMonitor.defaultPort
    @ObservationIgnored var spoofDetector = SpoofDetector()
    @ObservationIgnored var currentWiFiBSSID: @MainActor () -> String? = { WiFiState.currentBSSID() }
    @ObservationIgnored var dnsResolver: DNSResolver?
    public internal(set) var dnsResolverRunning = false
    public internal(set) var dnsProxyState: DNSProxyState = .inactive
    public internal(set) var routingState: RoutingState = .inactive
    @ObservationIgnored public var onRoutingChanged: ((Bool) -> Void)?
    public internal(set) var dnsBypassed = false
    public internal(set) var dnsUpstreamHealth: DNSUpstreamHealth = .healthy
    @ObservationIgnored var askSystemResolver: @Sendable (String) async -> Bool? = { await AppModel.systemResolverReachesProxy($0) }
    public var extensionHealth = ExtensionHealth()
    @ObservationIgnored public var resyncFilter: (() -> Void)?
    @ObservationIgnored public var onDNSProxyChanged: ((DNSProxySettings?) -> Void)?
    @ObservationIgnored public var onAppearanceChanged: ((AppearanceChoice) -> Void)?
    @ObservationIgnored var dnsResolverPort: UInt16 = DNSResolver.defaultPort
    public var securityCheckupReport: SecurityCheckupReport?
    public var checkupRunning = false
    @ObservationIgnored var customFed: [String: Date] = [:]
    @ObservationIgnored var locationRefresh: Task<Void, Never>?
    @ObservationIgnored let alertQueue: (any AlertQueueing)?
    @ObservationIgnored let store: Store
    static let evidenceKey = KeychainVaultKey(account: "evidence")
    @ObservationIgnored var evidenceKeys: any VaultKeyProvider = AppModel.evidenceKey
    var evidenceFindingIDs: Set<String> = []
    var evidenceGaps: [String: EvidenceGapRecord] = [:]
    @ObservationIgnored public var evidenceFetcher: (@Sendable ([String]) async -> EvidenceReply?)?
    @ObservationIgnored var tlsPosture = TlsPostureLedger()
    @ObservationIgnored var tlsPostureCounted: Set<String> = []
    var tlsPostureRevision = 0
    @ObservationIgnored var appInstalled: @Sendable (AppRef) -> Bool = RuleAnalyzer.defaultAppInstalled
    @ObservationIgnored var installedServiceApp: (String) -> AppRef? = AppModel.defaultInstalledApp
    @ObservationIgnored let flows = ConnectionStore()
    @ObservationIgnored var dirtyFlowIDs: Set<String> = []
    @ObservationIgnored var dirtyRuleIDs: Set<UUID> = []
    @ObservationIgnored var dirtyBlocklistIDs: Set<UUID> = []
    @ObservationIgnored var pendingRuleMatches: [UUID: (count: Int, at: Date)] = [:]
    @ObservationIgnored var pendingBlocklistMatches: [UUID: Int] = [:]
    @ObservationIgnored var analysisRevision = 0
    @ObservationIgnored var undecidedCache = UndecidedCache()
    @ObservationIgnored var analysisCache = AnalysisCache()
    @ObservationIgnored lazy var codeHashCache: BackgroundFileAnswers<Set<String>> = {
        let cache = BackgroundFileAnswers<Set<String>>(AppIdentityResolver.codeHashes(executablePath:))
        cache.learned = { [weak self] in self?.analysisRevision &+= 1; self?.codeHashRevision &+= 1 }
        return cache
    }()
    private(set) var codeHashRevision = 0
    @ObservationIgnored var dataVersion = 0
    @ObservationIgnored var trafficCache = TrafficCache()
    @ObservationIgnored var trackerCache = TrackerReportCache()
    @ObservationIgnored var reevaluation: Task<Void, Never>?
    @ObservationIgnored var verdictsStale = false
    @ObservationIgnored var overflowNoticed = false
    @ObservationIgnored let inputGuard = InputGuard()
    @ObservationIgnored var alertSound: @MainActor () -> Void = { NSSound.beep() }
    @ObservationIgnored var ruleSound: @MainActor (String) -> Void = SystemSounds.play
    @ObservationIgnored var lastAlertSoundAt: Date = .distantPast
    static let alertSoundInterval: TimeInterval = 2
    @ObservationIgnored var postNotification: @MainActor (_ title: String, _ body: String, _ category: String) -> Void = {
        SystemNotifier.post(title: $0, body: $1, category: $2)
    }
    @ObservationIgnored var dailyBackupDay: String?
    @ObservationIgnored var dailyBackupTask: Task<Void, Never>?
    @ObservationIgnored var reportTask: Task<Void, Never>?
    @ObservationIgnored var reportLastAttempt: Date?
    @ObservationIgnored var noticedAt: [String: Date] = [:]
    @ObservationIgnored var loginItem: any LoginItemControlling = SystemLoginItem()
    @ObservationIgnored var monitorExpansionSeeded = false
    @ObservationIgnored var monitorOpenedBySearch: Set<String> = []
    @ObservationIgnored var monitorExpansionSearch = ""
    @ObservationIgnored var watchesNetwork = true
    @ObservationIgnored var networkWatcher: NetworkWatcher?
    @ObservationIgnored var homeLocator: HomeLocator?
    @ObservationIgnored var regionHomeLocation: GeoLocation?
    @ObservationIgnored var homeLocationFix: GeoPoint?
    @ObservationIgnored var exitWatcher: ProcessExitWatcher?
    @ObservationIgnored var pauseExpiry: Task<Void, Never>?
    public internal(set) var revertWindow: RevertWindow?
    @ObservationIgnored var revertExpiry: Task<Void, Never>?
    @ObservationIgnored var lastPushedConfiguration: RuleEngine.Configuration?
    @ObservationIgnored var networkReported = false
    public internal(set) var exitReadings: [String: ExitReading] = [:]
    public internal(set) var exitLookupFailed = false
    @ObservationIgnored var exitPlanner = ExitRefreshPlanner()
    @ObservationIgnored var exitLookupTask: Task<Void, Never>?
    @ObservationIgnored var exitTimer: Task<Void, Never>?
    @ObservationIgnored var exitGeneration = 0
    @ObservationIgnored var exitReadingKey: String?
    @ObservationIgnored var exitLookup = ExitLookup.live
    @ObservationIgnored var lastNetworkChange: Date?
    @ObservationIgnored var signatureGeneration = 0
    @ObservationIgnored var signatureRetry: Task<Void, Never>?
    @ObservationIgnored let networkInterfaces = InterfaceResolver()
    @ObservationIgnored var blockedTodayStart: Int?
    @ObservationIgnored var clock: () -> Date = { Date() }
    @ObservationIgnored var systemBoot: () -> Date = SystemBoot.time
    @ObservationIgnored var loginSession: () -> Int? = LoginSession.id
    @ObservationIgnored var infrastructureAddresses: () -> Set<String> = { NetworkInfrastructure.addresses() }
    public internal(set) var dohList: DoHList?
    @ObservationIgnored var dohListDomains: Set<String> = []
    @ObservationIgnored var isRefreshingDoHList = false
    @ObservationIgnored var fetchDoHList: @Sendable (URL, BlocklistDownload.Validators?) async throws -> BlocklistParser.Result = { try await BlocklistDownload.fetch($0, validators: $1) }
    @ObservationIgnored var accumulatedIn: Double = 0
    @ObservationIgnored var accumulatedOut: Double = 0
    @ObservationIgnored var accumulatedByApp: [String: Double] = [:]
    @ObservationIgnored var accumulatedRuleIn: [UUID: Double] = [:]
    @ObservationIgnored var accumulatedRuleOut: [UUID: Double] = [:]
    @ObservationIgnored var accumulatedByFlow: [String: RuleRate] = [:]
    @ObservationIgnored var accumulatedOpenings: [String: Int] = [:]
    @ObservationIgnored var recentFlowBytes: [(bytes: [String: RuleRate], seconds: Double)] = []
    @ObservationIgnored var lastTick = Date()
    @ObservationIgnored var tickedDataVersion = -1
    @ObservationIgnored var tickedBucket = -1
    @ObservationIgnored var started = false
    @ObservationIgnored var tasks: [Task<Void, Never>] = []
    @ObservationIgnored var persistence: AsyncStream<PersistOp>.Continuation
    @ObservationIgnored var persistenceWriter: Task<Void, Never>?
    @ObservationIgnored let log = Logger(subsystem: "io.github.usenetj23.engf.app", category: "model")


    public init(store: Store, backend: (any FilterBackend)? = nil, evaluator: (any RuleEvaluating)? = nil,
                geoIP: (any GeoIPResolving)? = nil, alertQueue: (any AlertQueueing)? = nil) {
        self.store = store
        self.stagedStore = PendingBlocklistStore(directory:
            (store.url?.deletingLastPathComponent() ?? FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)"))
                .appendingPathComponent("PendingBlocklists"))
        self.backend = backend
        self.evaluator = evaluator
        self.geoIP = geoIP
        self.alertQueue = alertQueue
        let (stream, continuation) = AsyncStream<PersistOp>.makeStream(bufferingPolicy: .unbounded)
        self.persistence = continuation
        self.persistenceWriter = Task { [weak self] in
            for await op in stream {
                guard let store = self?.store else { break }
                do { try await op.apply(to: store) }
                catch { self?.persistenceFailed(error) }
            }
        }
    }

    static let lastRouteKey = "lastRoute"

    public static func live(backend: (any FilterBackend)? = nil, evaluator: (any RuleEvaluating)? = nil,
                            geoIP: (any GeoIPResolving)? = nil, alertQueue: (any AlertQueueing)? = nil) -> AppModel {
        var startupError: ModelError?
        let store: Store
        do { store = try Store(location: .file(Store.defaultURL())) }
        catch {
            startupError = ModelError(title: "Can’t open the eNGF database",
                                      message: "Changes will not be saved. \(error.localizedDescription)")
            store = (try? Store(location: .memory)) ?? { fatalError("in-memory SQLite unavailable") }()
        }
        let model = AppModel(store: store, backend: backend, evaluator: evaluator, geoIP: geoIP, alertQueue: alertQueue)
        model.feedCredentials = KeychainFeedCredentialStore()
        model.intelCredentials = KeychainFeedCredentialStore(service: "io.github.usenetj23.engf.app.intel", label: "eNGF reputation key")
        model.syncKeyStore = KeychainFeedCredentialStore(service: "io.github.usenetj23.engf.app.sync", label: "eNGF sync keys", thisDeviceOnly: true)
        model.configurationSealStore = KeychainFeedCredentialStore(service: "io.github.usenetj23.engf.app.seal",
                                                                   label: "eNGF configuration at quit", thisDeviceOnly: true)
        model.aiRequestReview = { [weak model] request in model?.confirmSending(request) ?? false }
        model.useAIKeys(KeychainFeedCredentialStore(service: "io.github.usenetj23.engf.app.ai", label: "eNGF AI provider key"))
        if let raw = UserDefaults.standard.string(forKey: lastRouteKey), let last = Route(rawValue: raw) { model.route = last }
        model.loadMonitorSearches(from: .standard)
        model.lastError = startupError
        return model
    }

    public static var preview: AppModel {
        let store = (try? Store(location: .memory)) ?? { fatalError("in-memory SQLite unavailable") }()
        let model = AppModel(store: store)
        model.bootstrapDefaults()
        model.isLoaded = true
        return model
    }
}


extension AppModel {
    public var activeProfile: Profile? { profiles.first { $0.id == activeProfileID } }

    var noVPNProfile: Profile? { noVPNProfile(in: profiles) }

    private func noVPNProfile(in profiles: [Profile]) -> Profile? {
        guard settings.switchProfilesAutomatically else { return nil }
        return profiles.sorted { $0.sortOrder < $1.sortOrder }
            .first { $0.autoSwitch && $0.activatesWithoutVPN == true && isHere($0.machineID) }
    }

    public var isNoVPNProfileInForce: Bool { noVPNProfile != nil && networkReported && !network.isTunneled }

    public var statusText: String { status.text }

    public var statusSubtitle: String {
        var s = mode.longTitle
        if let p = activeProfile { s += ", Profile “\(p.name)”" }
        return s
    }

    public var menuBarStatusText: String {
        if status == .active && !filterEnabled { return "Protection is off" }
        if status.isFiltering, lockdown { return "Lockdown is on" }
        if status.isFiltering, let pause { return pause.until.map { "Paused until \($0.formatted(date: .omitted, time: .shortened))" } ?? "Paused until restart" }
        if status.isFiltering, isNoVPNProfileInForce, let p = noVPNProfile { return "\(status.text), no VPN: \(p.name)" }
        return status.isFiltering ? "\(status.text), \(mode.longTitle)" : status.text
    }

    public var connectionCount: Int { monitorConnections().count }
    public var ruleCount: Int { rules.count }

    public var currentAlert: PendingAlert? {
        pendingAlerts.indices.contains(alertIndex) ? pendingAlerts[alertIndex] : nil
    }

    public var engineConfiguration: RuleEngine.Configuration {
        var configuration = RuleEngine.Configuration(rules: enforcedRules, groups: groups, blocklists: enforcedBlocklists, appGroups: appGroups,
                                 profile: activeProfile, mode: mode, filterEnabled: filterEnabled,
                                 allowIncomingFromLocalNetwork: settings.allowIncomingFromLocalNetwork, pause: pause,
                                 lockdown: lockdown, monitorOnly: monitorOnly, order: evaluationOrder, hostGroups: hostGroups, portGroups: portGroups,
                                 alertTimeout: settings.alertTimeout, allowUnanswered: settings.allowUnanswered,
                                 readServerNames: settings.readServerNames)
        configuration.schedules = schedules
        configuration.listSchedules = listSchedules
        configuration.helpersAnyProgram = settings.helpersAnyProgram
        configuration.vpnKillSwitch = settings.vpnKillSwitch
        configuration.routingEnabled = settings.routingEnabled
        configuration.linkFallbacks = linkQuality.fallbackRules
        configuration.routeNetworks = routeNetworks
        configuration.callMode = settings.callModeOn
        configuration.callModeApps = settings.callModeApps
        configuration.dataLimited = dataLimitedApps
        configuration.dataLimitUntil = dataLimitedApps.isEmpty ? nil : DataLimits.nextMidnight(after: clock())
        configuration.speedLimits = settings.appLimits.map(\.speed).filter(\.isActive)
        configuration.localRanges = settings.localRanges
        configuration.encryptsSavedCopy = settings.encryptSavedConfiguration
        configuration.noVPNProfile = noVPNProfile
        if settings.switchProfilesAutomatically, let fallback = profiles.first(where: \.isFallback) {
            configuration.unknownNetworkProfile = fallback
            configuration.profileNetwork = profileNetwork
        }
        configuration.inspection = inspectionSettings
        configuration.activeInterfaceKinds = networkReported ? network.activeKinds : nil
        configuration.exitCountries = exitReadings.mapValues { $0.country ?? "" }
        configuration.exitReadAt = exitReadings.values.map(\.at).max()
        configuration.revertWindow = revertWindow.map { RevertWindow(id: $0.id, deadline: $0.deadline, kinds: $0.kinds) }
        return configuration
    }

    public func evaluate(_ flow: FlowDescriptor, now: Date = Date()) -> Verdict? {
        evaluator?.evaluate(flow, configuration: engineConfiguration.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce), now: now)
    }
}


enum PersistOp: Sendable {
    case rules([Rule]), deleteRules([UUID])
    case groups([RuleGroup]), deleteGroup(UUID)
    case appGroups([AppGroup]), deleteAppGroup(UUID)
    case profiles([Profile]), deleteProfile(UUID)
    case blocklist(Blocklist, withEntries: Bool), deleteBlocklist(UUID)
    case connections([Connection])
    case log([LogEntry])
    case logRoute(RouteOutcome, appID: String, host: String, transport: TransportProtocol, direction: TrafficDirection, port: UInt16, since: Date)
    case traffic([TrafficLedger.Row])
    case flowTraffic([FlowTraffic.Row])
    case pruneFlowTraffic([TrafficResolution: Int])
    case apps([AppIdentity])
    case setting(String, String)
    case appSettings(AppSettings)
    case compact
    case evidence(FindingEvidence, retentionDays: Int, keys: any VaultKeyProvider)
    case tlsPosture([TlsPostureLedger.Row], now: Date)
    case pruneEvidence(now: Date, retentionDays: Int)
    case clearEvidence
    case clearHistory
    case deleteHistory([Connection])
    case prune(now: Date, retentionDays: Int, cutoffs: [TrafficResolution: Int], rolledUp: [TrafficLedger.Row])
    case replaceRules(groups: [RuleGroup], rules: [Rule])
    case barrier(CheckedContinuation<Void, Never>)

    var changesSetup: Bool {
        switch self {
        case .groups, .deleteGroup, .appGroups, .deleteAppGroup, .deleteProfile, .deleteBlocklist, .deleteRules, .replaceRules: true
        case .setting(let key, _): Self.setupKeys.contains(key)
        default: false
        }
    }

    static let setupKeys = Set(SettingsBackup.keys + ConfigurationFingerprint.protectionKeys).subtracting([StoreKey.activeProfileID])

    func apply(to store: Store) async throws {
        switch self {
        case .rules(let r): try await store.save(rules: r)
        case .deleteRules(let ids): try await store.deleteRules(ids: ids)
        case .groups(let g): try await store.save(groups: g)
        case .deleteGroup(let id): try await store.deleteGroup(id: id)
        case .appGroups(let g): try await store.save(appGroups: g)
        case .deleteAppGroup(let id): try await store.deleteAppGroup(id: id)
        case .profiles(let p): try await store.save(profiles: p)
        case .deleteProfile(let id): try await store.deleteProfile(id: id)
        case .blocklist(let b, let withEntries): try await store.save(blocklist: b, replacingEntries: withEntries)
        case .deleteBlocklist(let id): try await store.deleteBlocklist(id: id)
        case .connections(let c): try await store.save(connections: c)
        case .log(let entries): try await store.append(log: entries)
        case .logRoute(let o, let app, let host, let transport, let direction, let port, let since):
            try await store.setRoute(o, appID: app, host: host, transport: transport, direction: direction, port: port, since: since)
        case .traffic(let rows): try await store.save(trafficRows: rows)
        case .flowTraffic(let rows): try await store.save(flowRows: rows)
        case .pruneFlowTraffic(let cutoffs): try await store.pruneFlowRows(before: cutoffs)
        case .apps(let a): try await store.saveApps(a)
        case .setting(let k, let v): try await store.setSetting(k, v)
        case .appSettings(let s): try await store.saveAppSettings(s)
        case .compact: try await store.compact()
        case .evidence(let found, let days, let keys):
            guard let key = keys.key(), let sealed = EvidenceVault.seal(found, with: key) else { break }
            try await store.save(evidence: sealed, id: found.id, findingID: found.findingID, at: found.at, now: Date(), retentionDays: days)
        case .tlsPosture(let rows, let now): try await store.save(tlsPosture: rows, now: now)
        case .pruneEvidence(let now, let days): try await store.pruneEvidence(now: now, retentionDays: days)
        case .clearEvidence: try await store.deleteAllEvidence()
        case .clearHistory: try await store.clearHistory()
        case .deleteHistory(let c): try await store.deleteHistory(of: c)
        case .prune(let now, let days, let cutoffs, let rolled): try await store.pruneHistory(now: now, connectionRetentionDays: days, ledgerCutoffs: cutoffs, rolledUp: rolled)
        case .replaceRules(let g, let r): try await store.replaceRules(groups: g, rules: r)
        case .barrier(let c): c.resume()
        }
    }
}

extension AppModel {
    func persist(_ op: PersistOp) {
        if persistenceClosed, case .barrier = op {} else if persistenceClosed { return }
        persistence.yield(op)
        if op.changesSetup { noteVersionChange() }
    }

    func persistenceFailed(_ error: Error) {
        log.error("persistence failed: \(String(describing: error), privacy: .public)")
        lastError = ModelError(title: "Couldn’t save changes", message: error.localizedDescription)
    }

    public func flushPersistence() async {
        await settleVerdicts()
        flushDirtyState()
        await withCheckedContinuation { persist(.barrier($0)) }
    }

    func flushDirtyState() {
        if !pendingLog.isEmpty {
            persist(.log(pendingLog))
            pendingLog.removeAll()
            logRevision &+= 1
        }
        applyMatchCounts()
        if !dirtyFlowIDs.isEmpty {
            persist(.connections(dirtyFlowIDs.compactMap { flows[$0] }))
            dirtyFlowIDs.removeAll()
        }
        if !dirtyRuleIDs.isEmpty {
            let changed = rules.filter { dirtyRuleIDs.contains($0.id) }
            persist(.rules(changed))
            dirtyRuleIDs.removeAll()
        }
        for id in dirtyBlocklistIDs { if let b = blocklists.first(where: { $0.id == id }) { persist(.blocklist(b, withEntries: false)) } }
        dirtyBlocklistIDs.removeAll()
        if ledger.hasDirtyRows {
            persist(.traffic(ledger.takeDirty()))
            let changed = ledger.takeChangedApps()
            if !changed.isEmpty { persist(.apps(changed)) }
        }
        if flowTraffic.hasDirtyRows { persist(.flowTraffic(flowTraffic.takeDirty())) }
        if tlsPosture.hasDirtyRows {
            persist(.tlsPosture(tlsPosture.takeDirty(), now: Date()))
            tlsPostureRevision &+= 1
        }
    }
}
