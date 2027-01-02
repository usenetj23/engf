import Foundation
import AppKit
import Observation
import ENGFCore
import os

@MainActor @Observable
public final class AppModel {

    public internal(set) var rules: [Rule] {
        get { access(keyPath: \.rules); return storedRules }
        set { putRules(newValue) }
    }
    @ObservationIgnored private var storedRules: [Rule] = []
    public private(set) var usesExitCountry = false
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
        liveSetup.countMatches(matches)
        for i in storedBlocklists.indices {
            guard let count = counts[storedBlocklists[i].id] else { continue }
            storedBlocklists[i].blockedToday += count
            dirtyBlocklistIDs.insert(storedBlocklists[i].id)
        }
        statisticsRevision &+= 1
        publishCounts()
    }

    func forgetRuleMatches() {
        let counted = storedRules.indices.filter { storedRules[$0].matchCount != 0 || storedRules[$0].lastMatchedAt != nil }
        guard !counted.isEmpty else { return }
        withMutation(keyPath: \.rules) {
            for i in counted {
                (storedRules[i].matchCount, storedRules[i].lastMatchedAt) = (0, nil)
                dirtyRuleIDs.insert(storedRules[i].id)
            }
        }
        liveSetup.forgetMatches()
        publishCounts()
    }

    @ObservationIgnored var ruleActivities: [UUID: RuleActivity] = [:]
    public internal(set) var cellMinute = 0
    public internal(set) var groups: [RuleGroup] {
        get { access(keyPath: \.groups); return storedGroups }
        set { put(newValue, over: storedGroups, show: show(groups:)) }
    }
    @ObservationIgnored private var storedGroups: [RuleGroup] = []
    public internal(set) var endedRules: [Rule] = []
    public private(set) var appGroups: [AppGroup] = [] { didSet { analysisRevision &+= 1 } }
    public private(set) var hostGroups: [HostGroup] = [] { didSet { analysisRevision &+= 1 } }
    public private(set) var portGroups: [PortGroup] = [] { didSet { analysisRevision &+= 1 } }
    public private(set) var schedules: [Schedule] = [] { didSet { analysisRevision &+= 1 } }
    @ObservationIgnored let liveSetup = LiveSetup()
    @ObservationIgnored var isSetupLost = false
    @ObservationIgnored var persistenceClosed = false
    @ObservationIgnored var isRestored = false
    @ObservationIgnored var storeUnreadable = false
    var setupCopyProblem: String?
    @ObservationIgnored var isSetupCopyMissing = true
    @ObservationIgnored var groupWriteFailures = 0
    @ObservationIgnored var refusedInFlight = 0
    @ObservationIgnored var toldSetupCopyProblem = false
    @ObservationIgnored var unsavedAppGroupIDs: Set<UUID> = []
    @ObservationIgnored var unsavedRuleIDs: Set<UUID> = []
    @ObservationIgnored var unsavedRemovals: Set<UUID> = []
    @ObservationIgnored var isLossUntold = false
    @ObservationIgnored var isRuleSetUnsaved = false
    @ObservationIgnored var unsavedLists: [UUID: UnsavedList] = [:]
    @ObservationIgnored var unsavedGroupWrites: [RuleGroupWrite] = []
    @ObservationIgnored var isSavingRuleSet = false
    @ObservationIgnored var storeProblem: ModelError?
    @ObservationIgnored var rowsSkippedAtLoad = false
    var skippedRowsHeld = 0
    @ObservationIgnored var unreadableSettingKeys: [String] = []
    var damagedSettings = Store.DamagedSettings()
    var sentDespiteDamage = false
    var sentDespiteRows = false
    @ObservationIgnored var wasLooseAtLoad = false
    @ObservationIgnored var connectedDespiteDamage = false
    @ObservationIgnored var heldSettingKeys: Set<String> = []
    @ObservationIgnored var restoredSettingKeys: [String] = []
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
    var dataLimitProfileID: UUID?
    @ObservationIgnored var profileNetwork: String?
    public internal(set) var ruleSeparators: [RuleSeparator] {
        get { access(keyPath: \.ruleSeparators); return storedSeparators }
        set { put(newValue, over: storedSeparators, show: show(separators:)) }
    }
    @ObservationIgnored private var storedSeparators: [RuleSeparator] = []
    public internal(set) var evaluationOrder: [UUID]? {
        get { access(keyPath: \.evaluationOrder); return storedOrder }
        set { if newValue != storedOrder, !changeOrder(.putOrder(newValue)) { show(order: newValue) } }
    }
    @ObservationIgnored private var storedOrder: [UUID]?
    var savedOrder: [UUID]? {
        didSet {
            guard isLoaded, savedOrder != oldValue else { return }
            let json = savedOrder.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
            persist(.setting(StoreKey.savedEvaluationOrder, json ?? ""))
        }
    }
    var orderHistory: [OrderSnapshot] = []
    var separatorPlaces: [UUID: UUID] {
        get { access(keyPath: \.separatorPlaces); return storedPlaces }
        set { if newValue != storedPlaces, !changeOrder(.putPlaces(newValue)) { show(places: newValue) } }
    }
    @ObservationIgnored private var storedPlaces: [UUID: UUID] = [:]
    @ObservationIgnored var extraRuns: [String: Date] = [:]
    @ObservationIgnored var newRuleAnchor: UUID?
    public internal(set) var profiles: [Profile] {
        get { access(keyPath: \.profiles); return storedProfiles }
        set { put(newValue, over: storedProfiles, show: show(profiles:)) }
    }
    @ObservationIgnored private var storedProfiles: [Profile] = []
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
    @ObservationIgnored var recordingActivity: [String: Date] = [:]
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


    public internal(set) var status: FilterStatus = .unavailable(reason: stored("Filter extension not installed"))
    public internal(set) var filterEnabled = true
    public internal(set) var monitorOnly = false
    public var vpnServers: [VPNServer] = []
    public var routeViaVPN = false
    public var vpnServices: [VPNService] = []
    @ObservationIgnored var suggestionIDs: Set<UUID> = []
    @ObservationIgnored var suggestedKeys: Set<String> = []
    public internal(set) var pause: FilterPause?
    public internal(set) var lockdown = false
    public internal(set) var settingsUnlocked = false
    @ObservationIgnored var relockTask: Task<Void, Never>?
    public internal(set) var managedState = ManagedState()
    @ObservationIgnored var managedStamp: ManagedPreferences.Stamp?
    @ObservationIgnored public var heldManagedSettings: (@Sendable () async -> Data?)?
    @ObservationIgnored var modeUnderManagement: OperatingMode?
    @ObservationIgnored var managedWatch: Task<Void, Never>?
    @ObservationIgnored var managedFolder = ManagedPreferences.folder
    @ObservationIgnored var managedOwner: uid_t = 0
    @ObservationIgnored var screenObservers: [any NSObjectProtocol] = []
    public internal(set) var mode: OperatingMode = .alert
    public internal(set) var denyAllRuleID: UUID?
    public internal(set) var configurationProblems: [ConfigurationValidator.Problem] = []
    @ObservationIgnored var heldBackTold = ""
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
        didSet {
            if settings.unusedRuleDays != oldValue.unusedRuleDays || settings.blocklistsFollowAliases != oldValue.blocklistsFollowAliases { analysisRevision &+= 1 }
            if settings.ratesInBits != oldValue.ratesInBits { Formatting.setRatesInBits(settings.ratesInBits) }
            if settings.appearance != oldValue.appearance { onAppearanceChanged?(settings.appearance) }
            if settings.updatesDoHList, !oldValue.updatesDoHList { refreshDoHListIfDue() }
            if settings.checksKnownFlaws != oldValue.checksKnownFlaws || settings.asksNewServersOfFlawed != oldValue.asksNewServersOfFlawed { knownFlawsSettingChanged() } }
    }


    public internal(set) var liveInRate: Double = 0
    public internal(set) var menuBarInRate: Double = 0
    public internal(set) var menuBarOutRate: Double = 0
    public internal(set) var liveOutRate: Double = 0
    public internal(set) var appRates: [String: Double] = [:]
    @ObservationIgnored var ruleRates: [UUID: RuleRate] = [:]
    public internal(set) var flowRates: [UInt64: RuleRate] = [:]
    public internal(set) var flowHistory: [UInt64: [RuleRate]] = [:]
    @ObservationIgnored let liveRates = LiveRates()
    public internal(set) var speedHistory: [RatePoint] = []
    public internal(set) var isEditingWidgets = false
    public internal(set) var isBlockedFlashing = false
    @ObservationIgnored var blockedSinceTick = false
    @ObservationIgnored var audience = Audience.window
    @ObservationIgnored var currentAudience: () -> Audience = { .window }
    @ObservationIgnored var audienceWatch: AudienceWatch?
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
    public var selectedHostGroupID: UUID?
    var networkObjectRequest: NetworkObjectRequest?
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
    @ObservationIgnored var isChangingRulesTogether = false
    var ruleSteps = LiveSetup.Steps()
    @ObservationIgnored var isRestoringRules = false
    @ObservationIgnored var isRestoringOrder = false
    @ObservationIgnored var isChangingRulesUnasked = false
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
    @ObservationIgnored var fetchBlocklist: @Sendable (URL, FeedAuth?, Int?, BlocklistDownload.Validators?) async throws -> BlocklistParser.Result = { try await BlocklistDownload.fetch($0, auth: $1, csvColumn: $2, validators: $3) }
    @ObservationIgnored var stagings: [UUID: BlocklistStaging] = [:]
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
    @ObservationIgnored var endExecution: (ProcessExecution) -> EndOutcome = { AppModel.end($0) }
    @ObservationIgnored var deviceNameProbe: @Sendable (String) async -> String? = { ip in
        await Task.detached(priority: .userInitiated) { LanScanner.netBIOSName(of: ip) }.value
    }
    @ObservationIgnored var reverseLookup: @Sendable (String) async -> ReverseDNS.Lookup = { await ReverseDNS.lookupUnlessBusy(ip: $0) }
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
    public internal(set) var ownerDatabaseLoaded = false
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
    public var openHashReports: [String: OpenHashReport] = [:]
    public var openHashBusy: Set<String> = []
    public var openHashProblems: [String: String] = [:]
    @ObservationIgnored var openHashPausedUntil: Date?
    public var atomScanReports: [String: AtomScanReport] = [:]
    public var atomScanProblems: [String: String] = [:]
    var atomScanTasks: [String: Task<Void, Never>] = [:]
    var alertProgramHashes: [UUID: String] = [:]
    var hoodTools: [UUID: String] = [:]
    @ObservationIgnored var hoodToolsAsked: Set<UUID> = []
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
    @ObservationIgnored let searchHistory = SearchHistory()
    @ObservationIgnored var namesInFlight: Set<String> = []
    public internal(set) var listeningSockets: [ListeningSocket] = []
    @ObservationIgnored public var listeningScanner: (@Sendable () async -> [ListeningSocket]?)?
    @ObservationIgnored public var macReader: (@Sendable ([ListeningSocket]?) -> (MacSettings, SecurityCheckupReport))?
    @ObservationIgnored public var macBenchmarkReader: (@Sendable () -> MacBenchmarkReport?)?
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
    @ObservationIgnored var countryWatch = CountryWatch()
    @ObservationIgnored var listenerWatch = ListenerWatch()
    @ObservationIgnored var industrialWatch = IndustrialWatch()
    @ObservationIgnored var isReadingListeners = false
    public internal(set) var newApps = NewAppLedger()
    public var selectedNewAppID: String?
    @ObservationIgnored var configurationSent: Task<Void, Never>?
    @ObservationIgnored var newAppsFullNoted: Date?
    var newAppHashes: [String: String] = [:]
    @ObservationIgnored let uploads = UploadMeter()
    @ObservationIgnored var volumeBaselines: [String: TrafficBaseline] = [:]
    @ObservationIgnored var baselineLastBucket: Int = 0
    @ObservationIgnored var volumeDeviationAlerted: Set<String> = []
    @ObservationIgnored var dataLimitedApps: [AppRef] = []
    @ObservationIgnored var dataLimitSeen: [String: (day: Int, level: DataLimitLevel)] = [:]
    @ObservationIgnored var dataLimitSeeded = false
    @ObservationIgnored let dnsLookupWatch = DNSLookupWatch()
    @ObservationIgnored var dnsLookupPolledAt = Date.distantPast
    @ObservationIgnored var dnsLookupReading = false
    var localServices: [LocalService] = []
    var localSockets: [LocalSocket] = []
    var mcpServers: [MCPServer] = []
    var mcpProblems: [MCPSettingsProblem] = []
    var runningMCP: Set<String>? = []
    var seenClients: [String: [String: Date]] = [:]
    var modelAnswers: [String: LocalModelProbe.Answer] = [:]
    var localModels: LocalModelReport?
    @ObservationIgnored var modelLinks: [LocalModel.ID: LocalModelReport.Links] = [:]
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
    @ObservationIgnored let webhookDispatcher = WebhookDispatcher()
    @ObservationIgnored public var auditLog: AuditLog?
    public var requestedLogCategory: LogCategory?
    public var logCategory = LogCategory.all
    public var networkTool = NetworkTool.dnsBenchmark
    @ObservationIgnored var auditedRules: [UUID: String]?
    @ObservationIgnored var recordedFindings: [String: Date] = [:]
    @ObservationIgnored var unsentFindings: Set<String> = []
    @ObservationIgnored var findingsToResend: Set<String> = []
    @ObservationIgnored public var detonationFolder: URL?
    public var handoffs: [String: Handoff] = [:]
    @ObservationIgnored var captureQueue: [SecurityAlert] = []
    @ObservationIgnored var captureTask: Task<Void, Never>?
    @ObservationIgnored var capturingID: String?
    @ObservationIgnored var captureRetry: [String: Date] = [:]
    @ObservationIgnored var sentSinkholeDomains: [String] = []
    @ObservationIgnored var sentSinkholeGroups: [DNSListGroup] = []
    @ObservationIgnored var sinkholeLists: SinkholeListNames?
    @ObservationIgnored public var controlSocketPath: String?
    @ObservationIgnored public var widgetPublisher: WidgetPublisher?
    @ObservationIgnored var widgetFileWritten = true
    @ObservationIgnored let widgetActionToken = UUID().uuidString
    @ObservationIgnored var controlServer: ControlServer?
    @ObservationIgnored var isOnboardingShown = false
    @ObservationIgnored var confirmControlRestore: ControlRestoreAsker = { await AppModel.askToRestore($0, changes: $1, mayAct: $2, ending: $3) }
    @ObservationIgnored var askControlQuestion: ControlQuestionAsker?
    @ObservationIgnored var controlDesk = ControlDesk()
    @ObservationIgnored let controlLookup = ControlLookup()
    @ObservationIgnored var isControlUpdating = false
    @ObservationIgnored var isScreenAvailable: @MainActor () -> Bool = ScreenAvailability.current
    @ObservationIgnored var controlUptime: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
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
    @ObservationIgnored public var mcpConfigLoader: (@Sendable () -> MCPReading)?
    @ObservationIgnored var mcpFingerprints: [String: MCPFingerprint]?
    @ObservationIgnored var mcpUnread: Set<String>?
    @ObservationIgnored var mcpCleanup: [String]?
    @ObservationIgnored var mcpCleanupTriedAt = Date.distantPast
    @ObservationIgnored var mcpCleanupLacksRoom = false
    @ObservationIgnored var keysInDatabase: Set<UUID> = []
    @ObservationIgnored var isKeysCleanupDue = false
    @ObservationIgnored var keysCleanupTriedAt = Date.distantPast
    @ObservationIgnored var mcpCheckedAt = Date.distantPast
    @ObservationIgnored var mcpChecking = false
    public internal(set) var syslogStatus = SyslogStatus()
    @ObservationIgnored var webhookLastDispatch: [String: Date] = [:]
    @ObservationIgnored var handledCriticals: [String: Date] = [:]
    @ObservationIgnored var stickyAlerts: [String: SecurityAlert] = [:]
    @ObservationIgnored var launchQuestions: [String: LaunchQuestion] = [:]
    var paused = PausedPrograms()
    @ObservationIgnored var settledPrograms: [ProcessExecution] = []
    @ObservationIgnored var signalProgram: (ProcessExecution, Int32) -> Int32 = { $0.signal($1) }
    @ObservationIgnored var programState: (ProcessExecution) -> ProcessExecution.State = { $0.state }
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
    public internal(set) var captureAccessState: CaptureAccessState = .off
    public internal(set) var captureAccessInForce: CaptureAccessConfig?
    public internal(set) var captureAccessEvents: [CaptureAccessEvent] = []
    public internal(set) var captureAccessDroppedEvents = 0
    public internal(set) var captureAccessLostEvents = 0
    public internal(set) var secretReaders: [CaptureProcess] = []
    var envFileReaders: [EnvFileReader] = []
    @ObservationIgnored var hasTooLongPolicy = false
    public internal(set) var endpointCapabilities = EndpointCapabilities()
    @ObservationIgnored var launchItems = LaunchItemLedger()
    @ObservationIgnored let failedLogins = FailedLoginTally()
    var programNotices: [String: Set<ProgramWarning>] = [:]
    @ObservationIgnored var launchItemChanged: (String) -> Date? = AppModel.statusChange(of:)
    @ObservationIgnored public var onCaptureAccessChanged: ((CaptureAccessConfig?) -> Void)?
    @ObservationIgnored public var onCaptureAccessCommand: ((CaptureAccessCommand) -> Void)?
    public internal(set) var routingState: RoutingState = .inactive
    @ObservationIgnored public var onRoutingChanged: ((Bool) -> Void)?
    public internal(set) var dnsBypassed = false
    public internal(set) var dnsUpstreamHealth: DNSUpstreamHealth = .healthy
    @ObservationIgnored var askSystemResolver: @Sendable (String) async -> Bool? = { await AppModel.systemResolverReachesProxy($0) }
    public var extensionHealth = ExtensionHealth() {
        didSet { if extensionHealth.hasNoRules, holdsFilterBack, !storeUnreadable { endHoldingBack(); pushConfiguration() } }
    }
    @ObservationIgnored public var resyncFilter: (() -> Void)?
    @ObservationIgnored public var reinstallFilter: (() -> Void)?
    public var filterProblem: String?
    @ObservationIgnored public var onDNSProxyChanged: ((DNSProxySettings?) -> Void)?
    @ObservationIgnored public var onAppearanceChanged: ((AppearanceChoice) -> Void)?
    @ObservationIgnored var dnsResolverPort: UInt16 = DNSResolver.defaultPort
    public internal(set) var macCheck: MacCheck?
    public internal(set) var macCheckRunning = false
    public internal(set) var macBenchmark: MacBenchmarkReport?
    public internal(set) var macBenchmarkRunning = false
    public var auditRequested = false
    public var benchmarkRequested = false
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
    @ObservationIgnored var appInstalled: @Sendable (AppRef) -> Bool = AppModel.isAppInstalled
    @ObservationIgnored var installedServiceApp: (String) -> AppRef? = AppModel.defaultInstalledApp
    @ObservationIgnored let flows = ConnectionStore()
    @ObservationIgnored var dirtyFlowIDs: Set<String> = []
    @ObservationIgnored var movedFlowIDs: Set<String> = []
    @ObservationIgnored var dirtyRuleIDs: Set<UUID> = []
    @ObservationIgnored var dirtyBlocklistIDs: Set<UUID> = []
    @ObservationIgnored var countsDue = false
    @ObservationIgnored var historyGeneration = 0
    @ObservationIgnored var historyCuts: [(generation: Int, ids: Set<String>?)] = []
    @ObservationIgnored var writeFailures: [String: Int] = [:]
    @ObservationIgnored var unsavedChanges = UnsavedChanges()
    var unsavedReason: String?
    @ObservationIgnored var writeNumber = 0
    @ObservationIgnored var newestWrites: [String: Int] = [:]
    @ObservationIgnored var isSavingAgain = false
    @ObservationIgnored var pendingRuleMatches: [UUID: (count: Int, at: Date)] = [:]
    @ObservationIgnored var pendingBlocklistMatches: [UUID: Int] = [:]
    @ObservationIgnored var analysisRevision = 0
    @ObservationIgnored var undecidedCache = UndecidedCache()
    @ObservationIgnored var analysisCache = AnalysisCache()
    @ObservationIgnored var lastRuleSuggestions: [RuleSuggestion]?
    @ObservationIgnored var lastDoHFindings: [SecurityAlert] = []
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
    @ObservationIgnored var startedAt = Date()
    @ObservationIgnored var systemBoot: () -> Date = SystemBoot.time
    @ObservationIgnored var loginSession: () -> Int? = LoginSession.id
    @ObservationIgnored var infrastructureAddresses: () -> Set<String> = { NetworkInfrastructure.addresses() }
    @ObservationIgnored var macAddresses: () -> Set<IPAddress> = { NeighbourTable.ownAddresses(onNetworks: true) }
    public internal(set) var dohList: DoHList?
    @ObservationIgnored var dohListDomains: Set<String> = [] { didSet { dohServices = dohListDomains.isEmpty ? nil : DomainList(Array(dohListDomains)) } }
    @ObservationIgnored private(set) var dohServices: DomainList?
    @ObservationIgnored var isRefreshingDoHList = false
    @ObservationIgnored var fetchDoHList: @Sendable (URL, BlocklistDownload.Validators?) async throws -> BlocklistParser.Result = { try await BlocklistDownload.fetch($0, validators: $1) }
    public internal(set) var flawLists = FlawLists()
    public internal(set) var isRefreshingFlawLists = false
    public internal(set) var nvd = NVDRecord()
    var nvdRevision = 0
    @ObservationIgnored var nvdRound = 0
    @ObservationIgnored var programChecks: [String: ProgramCheck] = [:]
    @ObservationIgnored var programChecksBasis: MarksBasis?
    public internal(set) var nvdCandidates: [String: NVDCandidates] = [:]
    public internal(set) var nvdBusy: Set<String> = []
    public internal(set) var nvdProblems: [String: String] = [:]
    @ObservationIgnored var nvdPausedUntil: Date?
    public internal(set) var programMarks: [String: ProgramMark] = [:]
    public internal(set) var serviceFlaws: [String: ProgramFlaws] = [:]
    var servicePaths: [LocalService.ID: String] = [:]
    @ObservationIgnored var newServerWatches: [ServerWatch] = []
    @ObservationIgnored var unsavedFold: (changed: Set<UUID>, deleted: Set<UUID>) = ([], [])
    @ObservationIgnored var newServerWatchTask: Task<Void, Never>?
    @ObservationIgnored var fetchFlawList: @Sendable (FlawFeed, BlocklistDownload.Validators?) async throws -> (Data, BlocklistDownload.Validators) = { try await FlawFeed.fetch($0, $1) }
    var ruleSubscriptions: [RuleGroupSubscription] = []
    var ruleSubscriptionChecks: [UUID: RuleGroupCheck] = [:]
    @ObservationIgnored var refreshingRuleGroupIDs: Set<UUID> = []
    @ObservationIgnored var fetchRuleGroup: @Sendable (URL, BlocklistDownload.Validators?) async throws -> (RuleGroupContent, BlocklistDownload.Validators) = { try await BlocklistDownload.fetchRuleGroup($0, validators: $1) }
    @ObservationIgnored var accumulatedIn: Double = 0
    @ObservationIgnored var accumulatedOut: Double = 0
    @ObservationIgnored var accumulatedByApp: [String: Double] = [:]
    @ObservationIgnored var accumulatedRuleIn: [UUID: Double] = [:]
    @ObservationIgnored var accumulatedRuleOut: [UUID: Double] = [:]
    @ObservationIgnored var accumulatedByFlow: [String: RuleRate] = [:]
    @ObservationIgnored var accumulatedOpenings: [String: Int] = [:]
    @ObservationIgnored var accumulatedRefusals: [String: Int] = [:]
    @ObservationIgnored var countedDrops: Set<UUID> = []
    @ObservationIgnored var lastTick = Date()
    @ObservationIgnored var tickedDataVersion = -1
    @ObservationIgnored var tickedBucket = -1
    @ObservationIgnored var started = false
    @ObservationIgnored var tasks: [Task<Void, Never>] = []
    @ObservationIgnored var persistence: AsyncStream<QueuedWrite>.Continuation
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
        let (writes, queue) = AsyncStream<QueuedWrite>.makeStream(bufferingPolicy: .unbounded)
        persistence = queue
        persistenceWriter = Task { [weak self, store] in
            for await write in writes {
                guard self != nil else { return }
                do {
                    try await write.op.apply(to: store)
                    if let saved = write.confirms { self?.setupSaved(saved) }
                    if let kind = write.op.retryKind { self?.writeFailures[kind] = nil }
                    if case .refusedTried = write.op { self?.refusedInFlight -= 1 }
                    if write.isAgain { self?.savedAgain() }
                    if write.op.needsSetupCopy { self?.setupCopyMade(by: write.op) }
                } catch {
                    self?.persistenceFailed(error, keeping: write)
                }
            }
        }
    }

    func show(_ changes: LiveSetup.Changes) {
        guard changes.layout != nil, isLoaded else { return showEach(changes) }
        changeRulesTogether { showEach(changes) }
    }

    private func showEach(_ changes: LiveSetup.Changes) {
        if let layout = changes.layout { show(layout) }
        changes.schedules?.apply(to: &schedules)
        changes.portGroups?.apply(to: &portGroups)
        changes.appGroups?.apply(to: &appGroups)
        changes.hostGroups?.apply(to: &hostGroups)
        if let change = changes.rules { show(rules: change.applied(to: storedRules)) }
        if let change = changes.groups { show(groups: change.applied(to: storedGroups)) }
        if let change = changes.profiles { show(profiles: change.applied(to: storedProfiles)) }
        if let change = changes.separators { show(separators: change.applied(to: storedSeparators)) }
    }

    func show(_ state: LiveSetup.State, _ kinds: Set<LiveSetup.Kind>) {
        if kinds.contains(.schedules) { schedules = state.schedules }
        if kinds.contains(.portGroups) { portGroups = state.portGroups }
        if kinds.contains(.appGroups) { appGroups = state.appGroups }
        if kinds.contains(.hostGroups) { hostGroups = state.hostGroups }
        if kinds.contains(.profiles) { show(profiles: state.profiles) }
        if kinds.contains(.separators) { show(separators: state.separators) }
        if kinds == Set(LiveSetup.Kind.allCases) { show(state.layout) }
        if kinds.contains(.rules) { show(rules: state.rules) }
        if kinds.contains(.groups) { show(groups: state.groups) }
    }

    private func show(_ layout: LiveSetup.Layout) {
        if let places = layout.places { show(places: places) }
        if let order = layout.order { show(order: order.ids) }
    }

    func show(groups next: [RuleGroup]) {
        withMutation(keyPath: \.groups) { storedGroups = next }
        analysisRevision &+= 1
        reconcileOrder()
    }

    func show(profiles next: [Profile]) {
        let old = storedProfiles
        withMutation(keyPath: \.profiles) { storedProfiles = next }
        guard isLoaded else { return }
        if next != old { noteConfigurationChange(.profiles) }
        if noVPNProfile(in: old) != noVPNProfile { pushConfiguration() }
    }

    func show(separators next: [RuleSeparator]) {
        let old = storedSeparators
        withMutation(keyPath: \.ruleSeparators) { storedSeparators = next }
        guard suspension(of: old) != suspension(of: next) else { return }
        analysisRevision &+= 1
        if isLoaded { pushConfiguration() }
    }

    func show(order next: [UUID]?) {
        guard storedOrder != next else { return }
        withMutation(keyPath: \.evaluationOrder) { storedOrder = next }
        analysisRevision &+= 1
        guard isLoaded else { return }
        let json = next.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
        persist(.setting(StoreKey.evaluationOrder, json ?? ""))
        pushConfiguration()
    }

    func show(places next: [UUID: UUID]) {
        guard storedPlaces != next else { return }
        withMutation(keyPath: \.separatorPlaces) { storedPlaces = next }
        guard isLoaded, let data = try? JSONEncoder().encode(next) else { return }
        persist(.setting(StoreKey.separatorPlaces, String(decoding: data, as: UTF8.self)))
    }

    func show(rules next: [Rule]) {
        let old = storedRules
        ruleIndex = nil
        withMutation(keyPath: \.rules) { storedRules = next }
        publishCounts()
        guard !old.elementsEqual(storedRules, by: { $0.differsOnlyInStatistics(from: $1) }) else { return }
        let exit = storedRules.contains { $0.isEnabled && $0.exitCountry != nil }
        if exit != usesExitCountry { usesExitCountry = exit }
        analysisRevision &+= 1
        reconcileOrder(anew: isRestoringOrder || !isTopToBottom ? [] : rulesChangingAutomaticSection(from: old))
    }

    static let lastRouteKey = "lastRoute"

    static func restoredRoute(from defaults: UserDefaults) -> Route? {
        defaults.string(forKey: lastRouteKey).flatMap(Route.init(rawValue:))
    }

    public static func live(backend: (any FilterBackend)? = nil, evaluator: (any RuleEvaluating)? = nil,
                            geoIP: (any GeoIPResolving)? = nil, alertQueue: (any AlertQueueing)? = nil) -> AppModel {
        let (store, openError) = openStore()
        let model = AppModel(store: store, backend: backend, evaluator: evaluator, geoIP: geoIP, alertQueue: alertQueue)
        model.useKeychain()
        model.aiRequestReview = { [weak model] request in model?.confirmSending(request) ?? false }
        if let last = restoredRoute(from: .standard) { model.route = last }
        model.loadMonitorSearches(from: .standard)
        if let openError { model.storeNotOpened(openError) }
        return model
    }

    func storeNotOpened(_ problem: ModelError) {
        storeUnreadable = true
        persistenceClosed = true
        storeProblem = problem
        lastError = problem
    }

    private static func openStore() -> (Store, ModelError?) {
        do {
            return (try Store(location: .file(Store.defaultURL())), nil)
        } catch {
            let problem = ModelError(title: tr("Can’t open the eNGF database"), message: tr("\(error.localizedDescription) Nothing was changed, and the network filter keeps the rules it last received. Changes made now are lost. Quit eNGF and open it again."))
            return (memoryStore(), problem)
        }
    }

    static func memoryStore() -> Store {
        guard let store = try? Store(location: .memory) else { fatalError("in-memory SQLite unavailable") }
        return store
    }

    private func useKeychain() {
        let app = "io.github.usenetj23.engf.app"
        feedCredentials = KeychainFeedCredentialStore()
        intelCredentials = KeychainFeedCredentialStore(service: app + ".intel", label: "eNGF reputation key")
        syncKeyStore = KeychainFeedCredentialStore(service: app + ".sync", label: "eNGF sync keys", thisDeviceOnly: true)
        configurationSealStore = KeychainFeedCredentialStore(service: app + ".seal", label: "eNGF configuration at quit", thisDeviceOnly: true)
        useAIKeys(KeychainFeedCredentialStore(service: app + ".ai", label: "eNGF AI provider key"))
    }

    public static var preview: AppModel {
        let model = AppModel(store: memoryStore())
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
        let profile = activeProfile.map { tr("Profile “\($0.title)”") }
        guard status.isFiltering else { return filterStatusDetail ?? profile ?? "" }
        return [monitorOnly ? Self.monitoringModeTitle : mode.longTitle, profile].compactMap(\.self).joined(separator: ", ")
    }

    nonisolated static var monitoringModeTitle: String { tr("Monitoring Mode") }

    public var filterStatusDetail: String? {
        switch status {
        case .active, .off: return nil
        case .monitoringOnly, .unavailable: break
        }
        if let difference = filterVersionDifference {
            return tr("Filter extension \(difference.running) is still running, eNGF is \(difference.expected)")
        }
        return status == .monitoringOnly ? filterProblem.map { shown($0) } : nil
    }

    public var filterVersionDifference: (running: String, expected: String)? {
        guard !status.isFiltering, status != .off, case .failed(let problems)? = selfCheckOutcome else { return nil }
        for problem in problems {
            if case .versionMismatch(let running, let expected) = problem { return (running, expected) }
        }
        return nil
    }

    public var isFilterStalled: Bool { filterEnabled && !status.isFiltering && status != .off }

    public var offersFilterReinstall: Bool {
        reinstallFilter != nil && isFilterStalled && filterProblem != CaptureAccessState.connectedElsewhereReason
    }

    public var menuBarStatusText: String {
        if status == .active && !filterEnabled { return tr("Protection is off") }
        if status.isFiltering, let filterRulesNote { return filterRulesNote }
        if status.isFiltering, lockdown { return tr("Lockdown is on") }
        if status.isFiltering, let pause { return pause.until.map { tr("Paused until \($0.formatted(date: .omitted, time: .shortened))") } ?? tr("Paused until restart") }
        if status.isFiltering, isNoVPNProfileInForce, let p = noVPNProfile { return tr("\(status.text), no VPN: \(p.title)") }
        if let difference = filterVersionDifference { return tr("\(status.text), filter extension \(difference.running) runs") }
        return status.text
    }

    public var connectionCount: Int { monitorConnections().count }
    public var ruleCount: Int { rules.count }

    public var currentAlert: PendingAlert? {
        pendingAlerts.indices.contains(alertIndex) ? pendingAlerts[alertIndex] : nil
    }

    public var engineConfiguration: RuleEngine.Configuration {
        var configuration = RuleEngine.Configuration(rules: enforcedRules, groups: groups, blocklists: enforcedBlocklists, appGroups: appGroups,
                                 profile: activeProfile.map(withoutListsOfMissingGroups), mode: modeUnderManagement ?? mode, filterEnabled: filterEnabled,
                                 allowIncomingFromLocalNetwork: settings.allowIncomingFromLocalNetwork, pause: pause,
                                 lockdown: lockdown, monitorOnly: monitorOnly, order: evaluationOrder, hostGroups: hostGroups, portGroups: portGroups,
                                 alertTimeout: settings.alertTimeout, allowUnanswered: settings.allowUnanswered,
                                 readServerNames: settings.readServerNames)
        configuration.blocklistsFollowAliases = settings.blocklistsFollowAliases
        configuration.countsUnknownCountries = settings.countsUnknownCountries
        configuration.deniesWithoutApp = settings.blocksWhenClosed
        configuration.schedules = schedules
        configuration.listSchedules = listSchedules
        configuration.listGroupSchedules = listGroupSchedules
        configuration.helpersAnyProgram = settings.helpersAnyProgram
        configuration.vpnKillSwitch = settings.vpnKillSwitch
        configuration.routingEnabled = settings.routingEnabled
        configuration.routeViaVPN = routeViaVPN
        configuration.linkFallbacks = linkQuality.fallbackRules
        configuration.routeNetworks = routeNetworks
        configuration.callMode = settings.callModeOn
        configuration.callModeApps = settings.callModeApps
        configuration.dataLimited = dataLimitedApps
        configuration.dataLimitUntil = dataLimitedApps.isEmpty ? nil : DataLimits.nextMidnight(after: clock())
        configuration.speedLimits = settings.appLimits.map(\.speed).filter(\.isActive)
        configuration.newServerWatches = newServerWatches
        configuration.localRanges = settings.localRanges
        configuration.encryptsSavedCopy = settings.encryptSavedConfiguration
        configuration.noVPNProfile = noVPNProfile.map(withoutListsOfMissingGroups)
        if settings.switchProfilesAutomatically, let fallback = profiles.first(where: \.isFallback) {
            configuration.unknownNetworkProfile = withoutListsOfMissingGroups(fallback)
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
