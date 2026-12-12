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
    @ObservationIgnored var ruleCounts: (revision: Int, byApp: [AppIdentity: Int]) = (0, [:])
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

    func recordStatistics(rules: [Rule]?, blocklists: [Blocklist]?) {
        if let rules {
            storedRules = rules
            ruleIndex = nil
        }
        if let blocklists { storedBlocklists = blocklists }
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
    public internal(set) var appGroups: [AppGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var hostGroups: [HostGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var portGroups: [PortGroup] = [] { didSet { analysisRevision &+= 1 } }
    public internal(set) var schedules: [Schedule] = [] { didSet { analysisRevision &+= 1 } }
    @ObservationIgnored var persistenceClosed = false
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
    public internal(set) var profiles: [Profile] = []
    public internal(set) var blocklists: [Blocklist] {
        get { access(keyPath: \.blocklists); return storedBlocklists }
        set {
            withMutation(keyPath: \.blocklists) { storedBlocklists = newValue }
            publishCounts()
            reconcileOrder()
        }
    }
    @ObservationIgnored private var storedBlocklists: [Blocklist] = []
    public internal(set) var connections: [Connection] = []
    public var pendingAlerts: [PendingAlert] { alertQueue?.alerts ?? [] }
    public var alertIndex: Int { alertQueue?.currentIndex ?? 0 }

    public var captures: CaptureCenter {
        if let captureCenter { return captureCenter }
        let base = store.url?.deletingLastPathComponent()
            ?? FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        let center = CaptureCenter(directory: base.appendingPathComponent("Captures"))
        captureCenter = center
        return center
    }
    @ObservationIgnored private var captureCenter: CaptureCenter?

    @ObservationIgnored var pendingLog: [LogEntry] = []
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
    public internal(set) var mode: OperatingMode = .alert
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
        didSet { if settings.ratesInBits != oldValue.ratesInBits { Formatting.setRatesInBits(settings.ratesInBits) } }
    }


    public internal(set) var liveInRate: Double = 0
    public internal(set) var liveOutRate: Double = 0
    public internal(set) var appRates: [String: Double] = [:]
    @ObservationIgnored var ruleRates: [UUID: RuleRate] = [:]
    public internal(set) var flowRates: [String: RuleRate] = [:]
    public internal(set) var speedHistory: [RatePoint] = []
    @ObservationIgnored public internal(set) var ledger = TrafficLedger() { didSet { dataVersion &+= 1 } }
    public internal(set) var trafficRevision = 0
    public internal(set) var wifiNameAccess: WiFiNameAccess = .notDetermined
    public internal(set) var loginItemStatus: LoginItemStatus = .disabled
    var notificationAccess: NotificationAccess = .notDetermined
    public internal(set) var appleServicesOfferPending = false
    public internal(set) var trackerListOfferPending = false
    public internal(set) var networkFallbackOfferPending = false
    @ObservationIgnored var networkFallbackOfferAnswered = false
    public internal(set) var signatureLookupPending = false
    @ObservationIgnored var routerMismatchRaised: Set<String> = []
    public internal(set) var isFreshInstall = false
    public var isLearningReviewShown = false
    public internal(set) var refreshingBlocklistIDs: Set<UUID> = []
    @ObservationIgnored public var trackerCatalog: TrackerCatalog = .empty


    public var route: Route = .networkMonitor {
        didSet { paneRoutes[.holding(route)] = route }
    }
    @ObservationIgnored private var paneRoutes: [SidebarPane: Route] = [:]
    public var searchText = ""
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
    public var monitorConditionEditor: MonitorCondition?
    public var monitorGrouping: ConnectionGrouping = .apps
    public var monitorFocusApp: AppRef? = nil
    var monitorFocusSeparator: UUID? = nil
    var monitorFocusRule: UUID? = nil
    public var monitorExpanded: Set<String> = []
    public var ruleEditorRequest: RuleEditorRequest?
    public var lastError: ModelError?
    public var blocklistSubscribeRequested = false
    public var isProblemReportShown = false
    @ObservationIgnored var ruleSyncTask: Task<Void, Never>?
    var ruleSyncProblem: String?
    public internal(set) var isLoaded = false
    @ObservationIgnored public var windowOpener: (@MainActor () -> Void)?
    @ObservationIgnored var settingsOpener: (@MainActor () -> Void)?
    @ObservationIgnored public var openWindowByID: (@MainActor (String) -> Void)?
    @ObservationIgnored public var ruleEditorOpener: (@MainActor () -> Void)?
    @ObservationIgnored public var softwareUpdater: (any SoftwareUpdater)?
    @ObservationIgnored public var uninstaller: (any AppUninstaller)?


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
    @ObservationIgnored var namesInFlight: Set<String> = []
    public internal(set) var listeningSockets: [ListeningSocket] = []
    @ObservationIgnored public var listeningScanner: (@Sendable () async -> [ListeningSocket])?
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
    var localServices: [LocalService] = []
    var localSockets: [LocalSocket] = []
    var mcpServers: [MCPServer] = []
    var runningMCP: Set<String> = []
    var seenClients: [String: [String: Date]] = [:]
    var modelAnswers: [String: LocalModelProbe.Answer] = [:]
    var alertFeedback = AlertFeedbackLedger()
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
    @ObservationIgnored let webhookDispatcher = WebhookDispatcher()
    @ObservationIgnored public var auditLog: AuditLog?
    @ObservationIgnored var auditedRules: [UUID: String]?
    @ObservationIgnored var recordedFindings: [String: Date] = [:]
    @ObservationIgnored public var detonationFolder: URL?
    public var handoffs: [String: Handoff] = [:]
    @ObservationIgnored var sentSinkholeDomains: [String] = []
    @ObservationIgnored public var controlSocketPath: String?
    @ObservationIgnored var controlServer: ControlServer?
    public var diagnostics: [DiagnosticCheck: DiagnosticOutcome] = [:]
    @ObservationIgnored var testAlertIDs: Set<UUID> = []
    @ObservationIgnored var redundancyIndex: (key: [String], index: BlocklistIndex)?
    @ObservationIgnored var sendSyslog: @Sendable (SyslogTarget, [String]) -> Void = { $0.send($1) }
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
    public internal(set) var dnsBypassed = false
    @ObservationIgnored var askSystemResolver: @Sendable (String) async -> Bool? = { await AppModel.systemResolverReachesProxy($0) }
    public var extensionHealth = ExtensionHealth()
    @ObservationIgnored public var resyncFilter: (() -> Void)?
    @ObservationIgnored public var onDNSProxyChanged: ((DNSProxySettings?) -> Void)?
    @ObservationIgnored var dnsResolverPort: UInt16 = DNSResolver.defaultPort
    public var securityCheckupReport: SecurityCheckupReport?
    public var checkupRunning = false
    @ObservationIgnored var customFed: [String: Date] = [:]
    @ObservationIgnored var locationRefresh: Task<Void, Never>?
    @ObservationIgnored let alertQueue: (any AlertQueueing)?
    @ObservationIgnored let store: Store
    @ObservationIgnored var appInstalled: @Sendable (AppRef) -> Bool = RuleAnalyzer.defaultAppInstalled
    @ObservationIgnored var installedServiceApp: (String) -> AppRef? = AppModel.defaultInstalledApp
    @ObservationIgnored var flows: [String: Connection] = [:]
    @ObservationIgnored var dirtyFlowIDs: Set<String> = []
    @ObservationIgnored var dirtyRuleIDs: Set<UUID> = []
    @ObservationIgnored var dirtyBlocklistIDs: Set<UUID> = []
    @ObservationIgnored var flowChanges = FlowChanges()
    @ObservationIgnored var pendingRuleMatches: [UUID: (count: Int, at: Date)] = [:]
    @ObservationIgnored var pendingBlocklistMatches: [UUID: Int] = [:]
    @ObservationIgnored var analysisRevision = 0
    @ObservationIgnored var undecidedCache = UndecidedCache()
    @ObservationIgnored var analysisCache = AnalysisCache()
    @ObservationIgnored let codeHashCache = FileAnswerCache<Set<String>>()
    @ObservationIgnored var dataVersion = 0
    @ObservationIgnored var trafficCache = TrafficCache()
    @ObservationIgnored var trackerCache = TrackerReportCache()
    @ObservationIgnored var reevaluation: Task<Void, Never>?
    @ObservationIgnored var verdictsStale = false
    @ObservationIgnored var overflowNoticed = false
    @ObservationIgnored var alertSound: @MainActor () -> Void = { NSSound.beep() }
    @ObservationIgnored var lastAlertSoundAt: Date = .distantPast
    static let alertSoundInterval: TimeInterval = 2
    @ObservationIgnored var loginItem: any LoginItemControlling = SystemLoginItem()
    @ObservationIgnored var monitorExpansionSeeded = false
    @ObservationIgnored var watchesNetwork = true
    @ObservationIgnored var networkWatcher: NetworkWatcher?
    @ObservationIgnored var homeLocator: HomeLocator?
    @ObservationIgnored var regionHomeLocation: GeoLocation?
    @ObservationIgnored var homeLocationFix: GeoPoint?
    @ObservationIgnored var exitWatcher: ProcessExitWatcher?
    @ObservationIgnored var pauseExpiry: Task<Void, Never>?
    @ObservationIgnored var networkReported = false
    @ObservationIgnored var signatureGeneration = 0
    @ObservationIgnored var signatureRetry: Task<Void, Never>?
    @ObservationIgnored let networkInterfaces = InterfaceResolver()
    @ObservationIgnored var blockedTodayStart: Int?
    @ObservationIgnored var clock: () -> Date = { Date() }
    @ObservationIgnored var systemBoot: () -> Date = SystemBoot.time
    @ObservationIgnored var loginSession: () -> Int? = LoginSession.id
    @ObservationIgnored var infrastructureAddresses: () -> Set<String> = { NetworkInfrastructure.addresses() }
    @ObservationIgnored var accumulatedIn: Double = 0
    @ObservationIgnored var accumulatedOut: Double = 0
    @ObservationIgnored var accumulatedByApp: [String: Double] = [:]
    @ObservationIgnored var accumulatedRuleIn: [UUID: Double] = [:]
    @ObservationIgnored var accumulatedRuleOut: [UUID: Double] = [:]
    @ObservationIgnored var accumulatedByFlow: [String: RuleRate] = [:]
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
        model.aiRequestReview = { [weak model] request in model?.confirmSending(request) ?? false }
        model.useAIKeys(KeychainFeedCredentialStore(service: "io.github.usenetj23.engf.app.ai", label: "eNGF AI provider key"))
        if let raw = UserDefaults.standard.string(forKey: lastRouteKey), let last = Route(rawValue: raw) { model.route = last }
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
        return configuration
    }

    public func evaluate(_ flow: FlowDescriptor, now: Date = Date()) -> Verdict? {
        evaluator?.evaluate(flow, configuration: engineConfiguration, now: now)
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
    case traffic([TrafficLedger.Row])
    case apps([AppIdentity])
    case setting(String, String)
    case appSettings(AppSettings)
    case compact
    case clearHistory
    case prune(now: Date, retentionDays: Int, cutoffs: [TrafficResolution: Int])
    case replaceRules(groups: [RuleGroup], rules: [Rule])
    case barrier(CheckedContinuation<Void, Never>)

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
        case .traffic(let rows): try await store.save(trafficRows: rows)
        case .apps(let a): try await store.saveApps(a)
        case .setting(let k, let v): try await store.setSetting(k, v)
        case .appSettings(let s): try await store.saveAppSettings(s)
        case .compact: try await store.compact()
        case .clearHistory: try await store.clearHistory()
        case .prune(let now, let days, let cutoffs): try await store.pruneHistory(now: now, connectionRetentionDays: days, ledgerCutoffs: cutoffs)
        case .replaceRules(let g, let r): try await store.replaceRules(groups: g, rules: r)
        case .barrier(let c): c.resume()
        }
    }
}

extension AppModel {
    func persist(_ op: PersistOp) {
        if persistenceClosed, case .barrier = op {} else if persistenceClosed { return }
        persistence.yield(op)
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
            persist(.apps(Array(ledger.apps.values)))
        }
    }
}
