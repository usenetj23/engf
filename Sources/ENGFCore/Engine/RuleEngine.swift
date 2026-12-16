import Foundation

public struct RuleEngine: Sendable {
    public struct Configuration: Sendable, Codable {
        public var rules: [Rule]
        public var groups: [RuleGroup]
        public var blocklists: [Blocklist]
        public var appGroups: [AppGroup]
        public var profile: Profile?
        public var mode: OperatingMode
        public var filterEnabled: Bool
        public var allowIncomingFromLocalNetwork: Bool
        public var pause: FilterPause?
        public var lockdown: Bool
        public var monitorOnly: Bool
        public var order: [UUID]?
        public var hostGroups: [HostGroup]
        public var portGroups: [PortGroup]
        public var alertTimeout: Int
        public var allowUnanswered: Bool
        public var readServerNames: Bool
        public var schedules: [Schedule] = []
        public var listSchedules: [UUID: UUID] = [:]
        public var helpersAnyProgram = false
        public var vpnKillSwitch = false
        public var noVPNProfile: Profile?
        public var unknownNetworkProfile: Profile?
        public var profileNetwork: String?
        public var localRanges: [String] = []
        public var encryptsSavedCopy: Bool = true
        public var inspection = InspectionSettings()
        public var activeInterfaceKinds: Set<NetworkInterface.Kind>?
        public var routingEnabled: Bool = false
        public var linkFallbacks: Set<UUID> = []
        public var routeNetworks: [UUID: Set<NetworkSignature>] = [:]
        public var callMode: Bool = false
        public var callModeApps: [AppRef] = []
        public var dataLimited: [AppRef] = []
        public var dataLimitUntil: Date?
        public var speedLimits: [SpeedLimit] = []
        public var exitCountries: [String: String] = [:]
        public var exitReadAt: Date?
        public var revertWindow: RevertWindow?

        public func inForce(vpnCarriesTraffic: Bool, trustingProfile: Bool = true) -> Configuration {
            let other = !vpnCarriesTraffic ? noVPNProfile : nil
            guard let other = other ?? (trustingProfile ? nil : unknownNetworkProfile) else { return self }
            var changed = self
            changed.profile = other
            changed.mode = other.mode
            return changed
        }

        public static let alertTimeouts = 10...600
        public var heldSeconds: Int { min(max(alertTimeout, Self.alertTimeouts.lowerBound), Self.alertTimeouts.upperBound) }

        public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                    profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                    allowIncomingFromLocalNetwork: Bool = true, pause: FilterPause? = nil, lockdown: Bool = false,
                    monitorOnly: Bool = false, order: [UUID]? = nil, hostGroups: [HostGroup] = [], portGroups: [PortGroup] = [],
                    alertTimeout: Int = 120, allowUnanswered: Bool = false,
                    readServerNames: Bool = false) {
            self.readServerNames = readServerNames
            self.alertTimeout = alertTimeout
            self.allowUnanswered = allowUnanswered
            self.rules = rules; self.groups = groups; self.blocklists = blocklists; self.appGroups = appGroups
            self.profile = profile; self.mode = mode; self.filterEnabled = filterEnabled
            self.allowIncomingFromLocalNetwork = allowIncomingFromLocalNetwork; self.pause = pause; self.lockdown = lockdown
            self.monitorOnly = monitorOnly
            self.order = order
            self.hostGroups = hostGroups
            self.portGroups = portGroups
        }

        private enum CodingKeys: String, CodingKey {
            case rules, groups, blocklists, appGroups, profile, mode, filterEnabled, allowIncomingFromLocalNetwork, pause, lockdown, monitorOnly, order, hostGroups, portGroups, alertTimeout, allowUnanswered, readServerNames, schedules, listSchedules, helpersAnyProgram, vpnKillSwitch, noVPNProfile, localRanges, encryptsSavedCopy, inspection
            case routingEnabled, linkFallbacks, routeNetworks, callMode, callModeApps, dataLimited, dataLimitUntil, speedLimits, exitCountries, exitReadAt
            case unknownNetworkProfile, profileNetwork, revertWindow
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.init(rules: try c.decode([Rule].self, forKey: .rules), groups: try c.decode([RuleGroup].self, forKey: .groups),
                      blocklists: try c.decode([Blocklist].self, forKey: .blocklists), appGroups: try c.decode([AppGroup].self, forKey: .appGroups),
                      profile: try c.decodeIfPresent(Profile.self, forKey: .profile), mode: try c.decode(OperatingMode.self, forKey: .mode),
                      filterEnabled: try c.decode(Bool.self, forKey: .filterEnabled),
                      allowIncomingFromLocalNetwork: try c.decodeIfPresent(Bool.self, forKey: .allowIncomingFromLocalNetwork) ?? true,
                      pause: try c.decodeIfPresent(FilterPause.self, forKey: .pause),
                      lockdown: try c.decodeIfPresent(Bool.self, forKey: .lockdown) ?? false,
                      monitorOnly: try c.decodeIfPresent(Bool.self, forKey: .monitorOnly) ?? false,
                      order: try c.decodeIfPresent([UUID].self, forKey: .order),
                      hostGroups: try c.decodeIfPresent([HostGroup].self, forKey: .hostGroups) ?? [],
                      portGroups: try c.decodeIfPresent([PortGroup].self, forKey: .portGroups) ?? [])
            alertTimeout = try c.decodeIfPresent(Int.self, forKey: .alertTimeout) ?? 120
            allowUnanswered = try c.decodeIfPresent(Bool.self, forKey: .allowUnanswered) ?? false
            readServerNames = try c.decodeIfPresent(Bool.self, forKey: .readServerNames) ?? false
            schedules = try c.decodeIfPresent([Schedule].self, forKey: .schedules) ?? []
            listSchedules = try c.decodeIfPresent([UUID: UUID].self, forKey: .listSchedules) ?? [:]
            helpersAnyProgram = try c.decodeIfPresent(Bool.self, forKey: .helpersAnyProgram) ?? false
            vpnKillSwitch = try c.decodeIfPresent(Bool.self, forKey: .vpnKillSwitch) ?? false
            noVPNProfile = try c.decodeIfPresent(Profile.self, forKey: .noVPNProfile)
            unknownNetworkProfile = try c.decodeIfPresent(Profile.self, forKey: .unknownNetworkProfile)
            profileNetwork = try c.decodeIfPresent(String.self, forKey: .profileNetwork)
            localRanges = try c.decodeIfPresent([String].self, forKey: .localRanges) ?? []
            encryptsSavedCopy = try c.decodeIfPresent(Bool.self, forKey: .encryptsSavedCopy) ?? true
            routingEnabled = try c.decodeIfPresent(Bool.self, forKey: .routingEnabled) ?? false
            linkFallbacks = try c.decodeIfPresent(Set<UUID>.self, forKey: .linkFallbacks) ?? []
            routeNetworks = (try? c.decodeIfPresent([UUID: Set<NetworkSignature>].self, forKey: .routeNetworks)) ?? [:]
            callMode = try c.decodeIfPresent(Bool.self, forKey: .callMode) ?? false
            callModeApps = try c.decodeIfPresent([AppRef].self, forKey: .callModeApps) ?? []
            dataLimited = try c.decodeIfPresent([AppRef].self, forKey: .dataLimited) ?? []
            dataLimitUntil = try c.decodeIfPresent(Date.self, forKey: .dataLimitUntil)
            speedLimits = try c.decodeIfPresent([SpeedLimit].self, forKey: .speedLimits) ?? []
            exitCountries = try c.decodeIfPresent([String: String].self, forKey: .exitCountries) ?? [:]
            exitReadAt = try c.decodeIfPresent(Date.self, forKey: .exitReadAt)
            inspection = try c.decodeIfPresent(InspectionSettings.self, forKey: .inspection) ?? InspectionSettings()
            revertWindow = try c.decodeIfPresent(RevertWindow.self, forKey: .revertWindow)
        }
    }

    static func expandingPortGroups(_ rules: [Rule], groups: [PortGroup]) -> [Rule] {
        guard rules.contains(where: { if case .group = $0.condition.port { true } else { false } }) else { return rules }
        let items = Dictionary(groups.map { ($0.id, $0.items) }, uniquingKeysWith: { first, _ in first })
        return rules.flatMap { rule -> [Rule] in
            guard case .group(let id) = rule.condition.port else { return [rule] }
            return (items[id] ?? []).compactMap { item in
                var copy = rule
                switch (rule.condition.transport, item.transport) {
                case (.any, let t): copy.condition.transport = t
                case (let own, .any): copy.condition.transport = own
                case (let own, let t) where own == t: break
                default: return nil
                }
                copy.condition.port = item.matcher
                return copy
            }
        }
    }

    public let configuration: Configuration
    let activeGroupIDs: Set<UUID>
    private let ruleIndex: RuleIndex
    private let usesExitCountry: Bool
    private let usesIndex: Bool
    private let pinnedPathRules: [Rule]
    private let blocklistIndex: BlocklistIndex
    private let indexedLists: [BlocklistVersion]
    private let restrictedIndexes: [(version: BlocklistVersion, index: BlocklistIndex)]
    private let schedules: [UUID: Schedule]
    let appGroupSchedules: [UUID: UUID]
    private let tagGroups: [String: [AppGroup]]
    private let blocklistNames: [UUID: String]
    private let blocklistScopes: [UUID: BlocklistScope]
    private let reportShadow: ReportShadow?
    let positions: [UUID: Int]?
    public let hasRelayRules: Bool
    private let hostMatchers: [UUID: [ServerMatcher]]
    private let hostPorts: [UUID: [PortGroup.Item]]
    private let patternRules: [(rule: Rule, object: BytePatternObject)]
    private let compiledRegexes: [String: HostRegex]
    private let extraLocalRanges: [CIDR]
    private let countryLookup: (@Sendable (String) -> String?)?

    public func blocklistIndex(ifBuiltFrom versions: [BlocklistVersion]) -> BlocklistIndex? {
        versions == indexedLists ? blocklistIndex : nil
    }

    public init(_ configuration: Configuration, reusing previous: RuleEngine? = nil,
                countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.init(configuration, reusing: previous, countryLookup: countryLookup, usesIndex: true)
    }

    init(_ configuration: Configuration, reusing previous: RuleEngine?, countryLookup: (@Sendable (String) -> String?)?, usesIndex: Bool) {
        self.usesIndex = usesIndex
        var configuration = configuration
        configuration.rules = Self.expandingPortGroups(configuration.rules, groups: configuration.portGroups)
        self.configuration = configuration
        self.countryLookup = countryLookup
        var regexes: [String: HostRegex] = [:]
        for rule in configuration.rules {
            if case .regex(let pattern) = rule.condition.server, regexes[pattern] == nil { regexes[pattern] = HostRegex(pattern) }
        }
        self.compiledRegexes = regexes
        self.extraLocalRanges = configuration.localRanges.compactMap { CIDR($0.trimmingCharacters(in: .whitespaces)) }.filter(\.isAcceptableLocalRange)
        let profile = configuration.profile
        let activeGroupIDs = Set(configuration.groups.filter { g in
            g.isEnabled && (profile == nil || profile!.enabledGroupIDs.contains(g.id))
        }.map(\.id))
        self.activeGroupIDs = activeGroupIDs
        self.ruleIndex = RuleIndex(rules: configuration.rules, activeGroupIDs: activeGroupIDs)
        self.pinnedPathRules = configuration.rules.filter { rule in
            guard rule.isEnabled, rule.action != .pass, activeGroupIDs.contains(rule.groupID),
                  case .app(let ref) = rule.condition.app else { return false }
            return ref.identifyBy == .path && ref.pinnedHash != nil
        }
        let positions = configuration.order.map { order in
            Dictionary(order.enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: { first, _ in first })
        }
        self.positions = positions
        self.usesExitCountry = configuration.rules.contains { $0.isEnabled && $0.exitCountry != nil }
        self.hasRelayRules = configuration.rules.contains { $0.isEnabled && $0.asksForRelay && activeGroupIDs.contains($0.groupID) }
            || configuration.speedLimits.contains(where: \.isActive)
        self.hostMatchers = Dictionary(configuration.hostGroups.map { ($0.id, $0.matchers) }, uniquingKeysWith: { first, _ in first })
        let patternObjects = Dictionary(configuration.hostGroups.compactMap { group -> (UUID, BytePatternObject)? in
            guard group.kind == .application, !group.patterns.isEmpty,
                  group.patterns.count <= BytePattern.maximumPerObject else { return nil }
            let compiled = group.patterns.compactMap(\.compiled)
            return compiled.count == group.patterns.count ? (group.id, BytePatternObject(name: group.name, patterns: compiled)) : nil
        }, uniquingKeysWith: { first, _ in first })
        self.patternRules = patternObjects.isEmpty ? [] : configuration.rules.compactMap { rule in
            guard rule.isEnabled, activeGroupIDs.contains(rule.groupID), rule.action == .deny || rule.scheduledAction == .deny,
                  case .group(let id) = rule.condition.server, let object = patternObjects[id] else { return nil }
            return (rule, object)
        }
        self.hostPorts = Dictionary(configuration.hostGroups.filter { $0.kind == .application && !$0.ports.isEmpty }.map { ($0.id, $0.portItems) }, uniquingKeysWith: { first, _ in first })
        var activeLists = configuration.blocklists.filter { l in
            l.isEnabled && (profile == nil || profile!.enabledBlocklistIDs.contains(l.id))
        }
        if let positions { activeLists.sort { (positions[$0.id] ?? .max) < (positions[$1.id] ?? .max) } }
        let listSchedules = configuration.listSchedules
        let isRestricted = { (list: Blocklist) in list.scope != .allApps || listSchedules[list.id] != nil }
        let open = activeLists.filter { !isRestricted($0) }
        let versions = open.map(\.version)
        if let previous, previous.indexedLists == versions {
            self.blocklistIndex = previous.blocklistIndex
        } else {
            self.blocklistIndex = BlocklistIndexCache.shared.index(for: open)
        }
        self.indexedLists = versions
        self.restrictedIndexes = activeLists.filter(isRestricted).map { list in
            let version = list.version
            return (version, previous?.restrictedIndexes.first { $0.version == version }?.index ?? BlocklistIndexCache.shared.index(for: [list]))
        }
        self.schedules = Dictionary(configuration.schedules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var byTag: [String: [AppGroup]] = [:]
        for group in configuration.appGroups { for tag in AppGroup.normalizedTags(group.tags) { byTag[tag, default: []].append(group) } }
        self.tagGroups = byTag
        self.appGroupSchedules = Dictionary(configuration.appGroups.compactMap { g in g.scheduleID.map { (g.id, $0) } },
                                            uniquingKeysWith: { first, _ in first })
        self.blocklistNames = Dictionary(configuration.blocklists.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        self.blocklistScopes = Dictionary(configuration.blocklists.map { ($0.id, $0.scope) }, uniquingKeysWith: { first, _ in first })
        self.reportShadow = ReportShadow(configuration, reusing: previous?.reportShadow?.engine, countryLookup: countryLookup, usesIndex: usesIndex)
    }

    public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                allowIncomingFromLocalNetwork: Bool = true, countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.init(Configuration(rules: rules, groups: groups, blocklists: blocklists, appGroups: appGroups,
                                profile: profile, mode: mode, filterEnabled: filterEnabled,
                                allowIncomingFromLocalNetwork: allowIncomingFromLocalNetwork),
                  countryLookup: countryLookup)
    }
    public func requiresAllow(_ verdict: Verdict) -> Bool {
        guard let id = verdict.matchedRuleID else { return false }
        return configuration.rules.contains { $0.id == id && $0.blocksUnlessAllowed == true }
    }

    public func evaluate(_ request: ConnectionRequest, now: Date = Date(), isOpen: Bool = false) -> Verdict {
        var verdict = decide(request, now: now, isOpen: isOpen)
        if verdict.action == .allow, let reported = reportShadow?.wouldBlock(request, now: now, isOpen: isOpen) { verdict = reported }
        guard configuration.monitorOnly, !configuration.lockdown, verdict.action != .allow else { return verdict }
        return Verdict(action: .allow, source: verdict.source,
                       reason: "Monitoring mode: “\(verdict.reason)” would have \(Self.done(verdict.action)) it; the connection was allowed",
                       wouldHave: verdict.action)
    }

    final class ReportShadow: Sendable {
        let engine: RuleEngine
        let listIDs: Set<UUID>

        init?(_ configuration: Configuration, reusing previous: RuleEngine?, countryLookup: (@Sendable (String) -> String?)?, usesIndex: Bool) {
            let ids = Set(configuration.blocklists.filter(\.isReportOnly).map(\.id))
            guard !ids.isEmpty else { return nil }
            var enforced = configuration
            enforced.blocklists = configuration.blocklists.map { list in
                var copy = list
                if ids.contains(list.id) { copy.status = .on }
                return copy
            }
            listIDs = ids
            engine = RuleEngine(enforced, reusing: previous, countryLookup: countryLookup, usesIndex: usesIndex)
        }

        func wouldBlock(_ request: ConnectionRequest, now: Date, isOpen: Bool) -> Verdict? {
            let shadow = engine.decide(request, now: now, isOpen: isOpen)
            guard shadow.action == .deny, case .blocklist(let id, _) = shadow.source, listIDs.contains(id) else { return nil }
            return Verdict(action: .allow, source: shadow.source,
                           reason: "\(ConnectionExplainer.reportOnlyPrefix) “\(shadow.reason)” would have denied it; the connection was allowed",
                           wouldHave: .deny)
        }
    }

    private static func done(_ action: RuleAction) -> String {
        switch action {
        case .allow: "allowed"
        case .deny: "denied"
        case .ask: "asked about"
        case .pass: "noted"
        }
    }

    static func reason(for rule: Rule, appGroups: [AppGroup]) -> String {
        let title = rule.title(appGroups: appGroups)
        let name = rule.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty || name == title ? title : "\(name): \(title)"
    }

    private func decide(_ request: ConnectionRequest, now: Date, excluding: Set<UUID> = [], isOpen: Bool = false) -> Verdict {
        let cfg = configuration
        guard cfg.filterEnabled else {
            return Verdict(action: .allow, source: .filterDisabled, reason: "Filter is off, connection not evaluated")
        }
        if Self.isSystemDHCP(request) {
            return Verdict(action: .allow, source: .systemEssential, reason: "Network address setup by macOS, always allowed")
        }
        if let pause = cfg.pause, !cfg.lockdown, pause.isActive(at: now) {
            let until = pause.until.map { "until " + $0.formatted(date: .omitted, time: .shortened) } ?? "until the Mac restarts"
            return Verdict(action: .allow, source: .paused, reason: "Protection is paused \(until), so every connection is allowed")
        }
        if !isOpen, let held = heldForCall(request) { return held }
        if !isOpen, let full = heldForDataLimit(request, now: now) { return full }
        let failed = failedGuards(request, now: now, excluding: excluding)
        if let first = failed.first {
            let without = decide(request, now: now, excluding: excluding.union(failed.map(\.rule.id)), isOpen: isOpen)
            return without.action == .deny ? without : Verdict(action: .deny, source: .rule(first.rule.id), reason: first.reason)
        }
        if let stopped = stoppedByKillSwitch(request, now: now, excluding: excluding) { return stopped }
        let best = positions.map { first(for: request, now: now, positions: $0, excluding: excluding) }
            ?? strongest(for: request, now: now, excluding: excluding)
        if let best {
            switch best.kind {
            case .rule(let rule):
                if cfg.lockdown, rule.action != .allow {
                    return Verdict(action: .deny, source: .lockdown,
                                   reason: "Lockdown is on: only Allow rules pass (“\(rule.title(appGroups: cfg.appGroups))” would have \(Self.done(rule.action)) it)")
                }
                return Verdict(action: rule.action, source: .rule(rule.id), reason: Self.reason(for: rule, appGroups: cfg.appGroups))
            case .blocklist(let hit):
                let name = blocklistNames[hit.listID] ?? "blocklist"
                return Verdict(action: .deny, source: .blocklist(id: hit.listID, entry: hit.entry),
                               reason: "Blocked by blocklist “\(name)” (matches \(hit.entry))")
            }
        }
        let changed = hasChangedProgramRule(request, now: now) ? "The program changed since its rule was made. " : ""
        if request.direction == .incoming {
            if (cfg.profile?.trustsLocalNetwork ?? cfg.allowIncomingFromLocalNetwork) && isLocal(request) {
                return Verdict(action: .allow, source: .localNetworkIncoming,
                               reason: "No rule matched: incoming connections from the local network are allowed")
            }
            if cfg.lockdown {
                return Verdict(action: .deny, source: .lockdown,
                               reason: "Lockdown is on: incoming connections need an explicit Allow rule")
            }
            let a = cfg.profile?.incomingDefault.action ?? .allow
            return Verdict(action: a, source: .incomingDefault,
                           reason: changed + "No rule matched: incoming connections are \(a == .allow ? "allowed" : "denied") by default")
        }
        if cfg.lockdown {
            if isLocal(request) {
                return Verdict(action: .allow, source: .lockdown, reason: "Lockdown is on: the local network stays reachable")
            }
            return Verdict(action: .deny, source: .lockdown,
                           reason: changed + "Lockdown is on: only connections with an Allow rule go through")
        }
        let reason: String
        switch cfg.mode {
        case .alert: reason = "No rule matched: Alert Mode asks you"
        case .silentAllow: reason = "No rule matched: Silent Allow lets it through"
        case .silentDeny: reason = "No rule matched: Silent Deny blocks it"
        }
        return Verdict(action: cfg.mode.defaultAction, source: .modeDefault(cfg.mode), reason: changed + reason)
    }

    static func staysNearby(_ request: ConnectionRequest) -> Bool {
        if request.onLocalSubnet { return true }
        guard let address = request.ip.flatMap(IPAddress.init) else { return false }
        return address.isLoopback || address.isMulticast || address.isBroadcast || address.isLinkLocal
    }

    private func heldForCall(_ request: ConnectionRequest) -> Verdict? {
        let cfg = configuration
        guard cfg.callMode, request.direction == .outgoing, request.interface.kind != .loopback,
              request.ip.flatMap(IPAddress.init)?.isLoopback != true,
              let ref = cfg.callModeApps.first(where: { matches(RuleCondition(app: .app($0), direction: .outgoing), request, action: .deny) })
        else { return nil }
        return Verdict(action: .deny, source: .callMode, reason: "Call or game mode is on: new connections of \(ref.name) are blocked until it ends")
    }

    static let maxDataLimitSpan: TimeInterval = 2 * 86_400

    private func heldForDataLimit(_ request: ConnectionRequest, now: Date) -> Verdict? {
        let cfg = configuration
        guard !cfg.dataLimited.isEmpty, let until = cfg.dataLimitUntil, until > now, until.timeIntervalSince(now) <= Self.maxDataLimitSpan,
              request.direction == .outgoing, request.interface.kind != .loopback,
              request.ip.flatMap(IPAddress.init)?.isLoopback != true,
              let ref = cfg.dataLimited.first(where: { matches(RuleCondition(app: .app($0), direction: .outgoing), request, action: .deny) })
        else { return nil }
        let end = until.formatted(date: .omitted, time: .shortened)
        return Verdict(action: .deny, source: .dataLimit, reason: "Data limit reached: \(ref.name) used its daily data, new connections are blocked until \(end)")
    }

    public func speedLimit(for request: ConnectionRequest) -> SpeedLimit? {
        configuration.speedLimits.first { $0.isActive && matches(RuleCondition(app: .app($0.app), direction: .outgoing), request, action: .deny) }
    }

    func leavesOutsideVPN(_ request: ConnectionRequest) -> Bool {
        request.interface.kind != .vpn && request.interface.kind != .loopback && !Self.staysNearby(request)
    }

    func asksExitCountry(_ request: ConnectionRequest) -> Bool {
        request.direction == .outgoing && request.interface.kind != .loopback && !Self.staysNearby(request)
    }

    private func failedGuards(_ request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> [(rule: Rule, reason: String)] {
        let outsideVPN = leavesOutsideVPN(request)
        let asksExit = usesExitCountry && asksExitCountry(request)
        guard outsideVPN || asksExit else { return [] }
        let rules = applicable(for: request, now: now, excluding: excluding)
        var failed: [(rule: Rule, reason: String)] = []
        if outsideVPN {
            for rule in rules where rule.vpn == .required {
                failed.append((rule, "Only through VPN: \(rule.title(appGroups: configuration.appGroups))"))
            }
        }
        guard asksExit else { return failed }
        let named = Set(failed.map(\.rule.id))
        let exit = configuration.exitCountry(through: request.interface)
        let why = exit.map { "the exit country is \(CountryCatalog.name(of: $0))" } ?? "the exit country is not known"
        for rule in rules {
            guard let guarded = rule.exitCountry, !guarded.permits(exit: exit), !named.contains(rule.id) else { continue }
            failed.append((rule, "Exit country: \(rule.title(appGroups: configuration.appGroups)) is allowed \(guarded.phrase), \(why)"))
        }
        return failed
    }

    private func stoppedByKillSwitch(_ request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> Verdict? {
        guard configuration.vpnKillSwitch, leavesOutsideVPN(request),
              !applicable(for: request, now: now, excluding: excluding).contains(where: { $0.vpn == .exempt && $0.action == .allow })
        else { return nil }
        return Verdict(action: .deny, source: .vpnKillSwitch, reason: "VPN kill switch: this connection would not go through a VPN")
    }

    private func applicable(for request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> [Rule] {
        let rules = applicableRules(for: request, now: now)
        return excluding.isEmpty ? rules : rules.filter { !excluding.contains($0.id) }
    }

    private func strongest(for request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> Candidate? {
        var best: Candidate?
        for rule in applicable(for: request, now: now, excluding: excluding) where rule.action != .pass {
            let c = Candidate(rule: rule, spec: specificity(of: rule, for: request), isInherited: isInherited(rule, by: request))
            if best == nil || c.beats(best!) { best = c }
        }
        if let hit = blocklistHit(for: request, now: now) {
            let c = Candidate(blocklist: hit)
            if best == nil || c.beats(best!) { best = c }
        }
        return best
    }

    func specificity(of rule: Rule, for request: ConnectionRequest) -> Specificity {
        guard case .group(let id) = rule.condition.server else { return rule.condition.specificity }
        let matched = (hostMatchers[id] ?? []).filter { serverMatches($0, request) }.map { entry in
            var condition = rule.condition
            condition.server = entry
            return condition.specificity
        }
        return matched.max() ?? rule.condition.specificity
    }

    private func inExtraRange(_ address: IPAddress) -> Bool { extraLocalRanges.contains { $0.contains(address) } }

    private func isLocal(_ request: ConnectionRequest) -> Bool {
        request.isFromLocalNetwork || (request.ip.flatMap(IPAddress.init).map(inExtraRange) ?? false)
    }

    func serverMatches(_ server: ServerMatcher, _ r: ConnectionRequest, whenTimedOut: Bool = false) -> Bool {
        switch server {
        case .any: return true
        case .host(let h): return r.host.map { DomainName.normalize(h) == $0 } ?? false
        case .domain(let d): return r.host.map { DomainName.matches(host: $0, domain: d) } ?? false
        case .cidr(let range): return r.ip.flatMap(IPAddress.init).map(range.contains) ?? false
        case .network(.onLink): return r.isOnLink
        case .network(.localNetwork): return r.ip.flatMap(IPAddress.init).map { NetworkScope.localNetwork.contains($0) || inExtraRange($0) } ?? false
        case .network(.broadcast): return r.onSubnetBroadcast || (r.ip.flatMap(IPAddress.init)?.isBroadcast ?? false)
        case .network(let scope): return r.ip.flatMap(IPAddress.init).map(scope.contains) ?? false
        case .regex(let pattern): return r.host.map { compiledRegexes[pattern]?.matches($0, whenTimedOut: whenTimedOut) ?? false } ?? false
        case .group(let id):
            if let ports = hostPorts[id], !ports.contains(where: { $0.low <= r.servicePort && r.servicePort <= $0.high && $0.transport.matches(r.transport) }) { return false }
            return hostMatchers[id]?.contains { serverMatches($0, r) } ?? false
        case .unsupported: return false
        }
    }

    private func first(for request: ConnectionRequest, now: Date, positions: [UUID: Int], excluding: Set<UUID>) -> Candidate? {
        var best: (position: Int, candidate: Candidate)?
        func consider(_ candidate: Candidate, _ position: Int) {
            if let current = best, position > current.position || (position == current.position && !candidate.beats(current.candidate)) { return }
            best = (position, candidate)
        }
        for rule in applicable(for: request, now: now, excluding: excluding) where rule.action != .pass {
            consider(Candidate(rule: rule, spec: specificity(of: rule, for: request), isInherited: isInherited(rule, by: request)),
                     positions[rule.id] ?? .max)
        }
        if let hit = blocklistHit(for: request, now: now, rank: { positions[$0.listID] ?? .max }) {
            consider(Candidate(blocklist: hit), positions[hit.listID] ?? .max)
        }
        return best?.candidate
    }

    private func blocklistHit(for request: ConnectionRequest, now: Date, rank: ((BlocklistIndex.Hit) -> Int)? = nil) -> BlocklistIndex.Hit? {
        let host = request.direction == .outgoing ? request.host : nil
        var best: BlocklistIndex.Hit?
        let indexes = [blocklistIndex] + restrictedIndexes.map(\.index)
        for index in indexes {
            guard let hit = index.match(host: host, ip: request.ip, where: { applies($0, to: request, now: now) }, rank: rank) else { continue }
            if let current = best {
                if let rank {
                    if rank(hit) >= rank(current) { continue }
                } else if !(hit.specificity > current.specificity) {
                    continue
                }
            }
            best = hit
        }
        return best
    }

    public func openSchedules(at date: Date) -> Set<UUID> {
        Set(schedules.values.filter { $0.isActive(at: date) }.map(\.id))
    }

    func isOpen(_ scheduleID: UUID?, at now: Date) -> Bool {
        guard let scheduleID else { return true }
        return schedules[scheduleID]?.isActive(at: now) == true
    }

    func isInForce(_ rule: Rule, at now: Date) -> Bool {
        guard !rule.lifetime.isExpired(at: now), rule.scheduledAction != nil || isOpen(rule.scheduleID, at: now),
              isOpen(rule.sectionScheduleID, at: now) else { return false }
        if case .group(let id) = rule.condition.app { return isOpen(appGroupSchedules[id], at: now) }
        return true
    }

    func current(_ rule: Rule, at now: Date) -> Rule {
        guard let action = rule.scheduledAction, rule.scheduleID != nil, isOpen(rule.scheduleID, at: now) else { return rule }
        var rule = rule
        rule.action = action
        return rule
    }

    private func applies(_ hit: BlocklistIndex.Hit, to request: ConnectionRequest, now: Date) -> Bool {
        isOpen(configuration.listSchedules[hit.listID], at: now)
            && ((blocklistScopes[hit.listID] ?? .allApps) == .allApps || KnownBrowsers.isBrowser(request.app))
    }

    public static func precedenceOrder(rules: [Rule], blocklists: [Blocklist]) -> [UUID] {
        let passing = rules.filter { $0.action == .pass }.map(\.id)
        let sorted = rules.filter { $0.action != .pass }.map { Candidate(rule: $0, spec: $0.condition.specificity) }.sorted { $0.beats($1) }
        let ids = sorted.compactMap { candidate -> UUID? in
            if case .rule(let rule) = candidate.kind { rule.id } else { nil }
        }
        let lists = sorted.firstIndex { !$0.isPriority && $0.spec.serverRank == 0 } ?? ids.endIndex
        return passing + Array(ids[..<lists]) + blocklists.map(\.id) + Array(ids[lists...])
    }

    private func hasChangedProgramRule(_ request: ConnectionRequest, now: Date) -> Bool {
        pinnedPathRules.contains { rule in
            guard case .app(var ref) = rule.condition.app, ref.isChangedProgram(request.app),
                  isInForce(rule, at: now) else { return false }
            ref.pinnedHash = nil
            var condition = rule.condition
            condition.app = .app(ref)
            return matches(condition, request, action: current(rule, at: now).action)
        }
    }

    static let systemDHCPClientPath = "/usr/libexec/configd"

    static func isSystemDHCP(_ r: ConnectionRequest) -> Bool {
        r.app.path == systemDHCPClientPath && r.app.signing.kind == .appleSystem
            && r.transport == .udp && (r.port == 67 || r.port == 547)
    }

    public func applicableRules(for request: ConnectionRequest, now: Date) -> [Rule] {
        (usesIndex ? ruleIndex.candidates(for: request) : ruleIndex.allRules).compactMap { candidate in
            guard isInForce(candidate, at: now) else { return nil }
            let rule = current(candidate, at: now)
            return matches(rule.condition, request, action: rule.action, helpers: rule.coversHelpers == true, at: now) ? rule : nil
        }
    }

    public func bytePatterns(for request: ConnectionRequest, now: Date = Date()) -> [BytePatternObject] {
        guard !patternRules.isEmpty else { return [] }
        var found: [BytePatternObject] = []
        for (candidate, object) in patternRules where isInForce(candidate, at: now) {
            let rule = current(candidate, at: now)
            var condition = rule.condition
            condition.server = .any
            guard rule.action == .deny, matches(condition, request, action: .deny, helpers: rule.coversHelpers == true, at: now),
                  !found.contains(object) else { continue }
            found.append(object)
        }
        return found.sorted { $0.name < $1.name }
    }

    public func extraRules(for request: ConnectionRequest, now: Date = Date()) -> [Rule] {
        let verdict = decide(request, now: now)
        switch verdict.source {
        case .filterDisabled, .paused, .systemEssential: return []
        default: break
        }
        let decider = verdict.matchedRuleID ?? verdict.matchedBlocklistID
        let limit = positions.map { positions in decider.flatMap { positions[$0] } ?? .max } ?? .max
        return applicableRules(for: request, now: now).filter { rule in
            guard rule.extras?.isEmpty == false else { return false }
            return rule.id == decider || (rule.action == .pass && positions.map { ($0[rule.id] ?? .max) < limit } ?? true)
        }
    }

    public var needsResponsibleApp: Bool {
        configuration.rules.contains { $0.isEnabled && ($0.condition.via != nil || $0.coversHelpers == true) }
    }

    private func isInherited(_ rule: Rule, by request: ConnectionRequest) -> Bool {
        guard rule.coversHelpers == true, !matches(rule.condition, request, action: rule.action) else { return false }
        return rule.action == .allow || !AuditPostureEngine.isSharedSystemHelper(request.app)
    }

    private func isHelper(_ app: AppIdentity, of ref: AppRef, action: RuleAction) -> Bool {
        let isTool = ref.contains(toolIn: app)
        let isStarted = app.responsible.map { ref.matches($0.identity) || action != .allow && (ref.matchesInEitherWorld($0.identity) || ref.isVersion($0.identity)) } ?? false
        guard isTool || isStarted else { return false }
        if action != .allow || (isStarted && configuration.helpersAnyProgram) { return true }
        guard app.signing.isVerified else { return false }
        if let team = ref.teamID { return app.signing.teamID == team }
        return isTool && app.signing.kind == .appleSystem
    }

    public func hasNamedServerRule(for app: AppIdentity, now: Date = Date()) -> Bool {
        configuration.rules.contains { rule in
            guard rule.isEnabled, activeGroupIDs.contains(rule.groupID), isInForce(rule, at: now) else { return false }
            switch rule.condition.server {
            case .host, .domain, .regex: break
            case .group(let id):
                guard hostMatchers[id]?.contains(where: { if case .cidr = $0 { false } else { true } }) == true else { return false }
            case .any, .cidr, .network, .unsupported: return false
            }
            switch rule.condition.app {
            case .any: return false
            case .app(let ref): return ref.matches(app)
            case .group(let id): return configuration.appGroups.first(where: { $0.id == id })?.contains(app) == true
            case .tag(let tag): return (tagGroups[tag] ?? []).contains { $0.contains(app) }
            case .appleServices: return AppleServices.contains(app)
            case .developer(let developer): return developer.matches(app)
            }
        }
    }

    public func matches(_ c: RuleCondition, _ r: ConnectionRequest, action: RuleAction = .allow, helpers: Bool = false, at now: Date? = nil) -> Bool {
        let covers = { (ref: AppRef) in
            ref.matches(r.app) || (action != .allow && (ref.matchesInEitherWorld(r.app) || ref.contains(toolIn: r.app) || ref.isVersion(r.app)))
                || (helpers && isHelper(r.app, of: ref, action: action))
        }
        switch c.app {
        case .any: break
        case .app(let ref): if !covers(ref) { return false }
        case .group(let id):
            guard let g = configuration.appGroups.first(where: { $0.id == id }), g.members.contains(where: covers) else { return false }
        case .tag(let tag):
            let carrying = (tagGroups[tag] ?? []).filter { now == nil || isOpen(appGroupSchedules[$0.id], at: now!) }
            guard carrying.contains(where: { $0.members.contains(where: covers) }) else { return false }
        case .appleServices: if !AppleServices.contains(r.app) { return false }
        case .developer(let developer): if !developer.matches(r.app) { return false }
        }
        if c.verifiedOnly, !r.app.signing.isVerified || r.app.signing.isDevelopment == true { return false }
        if let owner = c.owner {
            guard let id = r.app.userID, owner.matches(id) else { return false }
        }
        if let activity = c.whileInterface, !activity.matches(configuration.activeInterfaceKinds) { return false }
        if let script = c.script {
            guard let running = r.app.script, running.path == script.path else { return false }
            if action == .allow, !script.isUnchanged(running) { return false }
        }
        if let via = c.via {
            guard let starter = r.app.responsible, via.matches(starter.identity) else { return false }
        }
        if !serverMatches(c.server, r, whenTimedOut: action != .allow) { return false }
        if !geoMatches(c.geo, r) { return false }
        return c.port.matches(r.servicePort) && c.transport.matches(r.transport) && c.direction.matches(r.direction) && c.interface.matches(r.interface)
    }

    func geoMatches(_ geo: GeoMatcher, _ r: ConnectionRequest) -> Bool {
        switch geo {
        case .any: return true
        case .countries(let list), .except(let list):
            guard !list.isEmpty, let ip = r.ip, let code = countryLookup?(ip)?.uppercased() else { return false }
            let contains = list.contains { $0.uppercased() == code }
            if case .countries = geo { return contains }
            return !contains
        }
    }

    private struct Candidate {
        enum Kind { case rule(Rule), blocklist(BlocklistIndex.Hit) }
        var kind: Kind
        var spec: Specificity

        var isInherited = false

        init(rule: Rule, spec: Specificity, isInherited: Bool = false) {
            kind = .rule(rule); self.spec = spec; self.isInherited = isInherited
        }
        init(blocklist hit: BlocklistIndex.Hit) { kind = .blocklist(hit); spec = hit.specificity }

        var isUser: Bool { if case .rule = kind { true } else { false } }
        var isPriority: Bool { if case .rule(let r) = kind { r.isPriority } else { false } }
        var actionRank: Int {
            switch kind {
            case .blocklist: 2
            case .rule(let r): r.action == .deny ? 2 : (r.action == .ask ? 1 : 0)
            }
        }
        var created: Date { if case .rule(let r) = kind { r.createdAt } else { .distantPast } }
        var tieID: String { if case .rule(let r) = kind { r.id.uuidString } else { "" } }

        func beats(_ o: Candidate) -> Bool {
            if isPriority != o.isPriority { return isPriority }
            if spec != o.spec { return spec > o.spec }
            if isUser != o.isUser { return isUser }
            if isInherited != o.isInherited { return o.isInherited }
            if actionRank != o.actionRank { return actionRank > o.actionRank }
            if created != o.created { return created > o.created }
            return tieID > o.tieID
        }
    }
}
