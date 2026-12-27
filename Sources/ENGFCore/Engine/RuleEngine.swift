import Foundation
import os

public struct RuleEngine: Sendable {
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
    let ruleIndex: RuleIndex
    private let usesExitCountry: Bool
    private let usesIndex: Bool
    let pinnedPathRules: [Rule]
    private let blocklistIndex: BlocklistIndex
    private let indexedLists: [BlocklistVersion]
    private let restrictedIndexes: [(version: BlocklistVersion, index: BlocklistIndex)]
    let schedules: [UUID: Schedule]
    let appGroupSchedules: [UUID: UUID]
    let tagGroups: [String: [AppGroup]]
    let blocklistNames: [UUID: String]
    private let blocklistScopes: [UUID: BlocklistScope]
    private let reportShadow: ReportShadow?
    private(set) var core: RuleCore?
    let positions: [UUID: Int]?
    public let hasVPNRouteRules: Bool
    public let hasRelayRules: Bool
    public let hasKillSwitchRoutes: Bool
    let hostMatchers: [UUID: [ServerMatcher]]
    let hostPorts: [UUID: [PortGroup.Item]]
    private let patternRules: [(rule: Rule, object: BytePatternObject)]
    let compiledRegexes: [String: HostRegex]
    let extraLocalRanges: [CIDR]
    let countryLookup: (@Sendable (String) -> String?)?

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
        let inProfile = { (id: UUID, chosen: KeyPath<Profile, Set<UUID>>) in configuration.profile?[keyPath: chosen].contains(id) ?? true }
        let activeGroupIDs = Set(configuration.groups.filter {
            $0.isEnabled && ($0.id == ManagedSettings.groupID || inProfile($0.id, \.enabledGroupIDs))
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
        self.hasKillSwitchRoutes = configuration.rules.contains {
            $0.isEnabled && $0.asksForRelay && $0.routeVia != nil && $0.routeIfUnavailable == .block && activeGroupIDs.contains($0.groupID)
        }
        self.hasVPNRouteRules = configuration.routeViaVPN && configuration.rules.contains { rule in
            guard rule.isEnabled, rule.action == .allow, activeGroupIDs.contains(rule.groupID), case .vpn? = rule.routeVia else { return false }
            return true
        }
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
        var activeLists = configuration.blocklists.filter { $0.isEnabled && inProfile($0.id, \.enabledBlocklistIDs) }
        if let positions { activeLists.sort { (positions[$0.id] ?? .max) < (positions[$1.id] ?? .max) } }
        let listSchedules = configuration.listSchedules
        let isRestricted = { (list: Blocklist) in list.scope != .allApps || listSchedules[list.id] != nil }
        let open = activeLists.filter { !isRestricted($0) }
        let versions = open.map(\.version)
        (blocklistIndex, indexedLists) = (previous?.blocklistIndex(ifBuiltFrom: versions) ?? BlocklistIndexCache.shared.index(for: open), versions)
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
        blocklistNames = Dictionary(keepingFirst: configuration.blocklists.map { ($0.id, $0.name) })
        blocklistScopes = Dictionary(keepingFirst: configuration.blocklists.map { ($0.id, $0.scope) })
        self.reportShadow = ReportShadow(configuration, reusing: previous?.reportShadow?.engine, countryLookup: countryLookup, usesIndex: usesIndex)
        guard usesIndex else { return }
        core = RuleCore(self)
        if core == nil { Self.log.fault("The Rust rule engine did not take the rules: they are evaluated in Swift") }
    }

    public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                allowIncomingFromLocalNetwork: Bool = true, countryLookup: (@Sendable (String) -> String?)? = nil) {
        var configuration = Configuration(rules: rules, groups: groups, blocklists: blocklists, appGroups: appGroups, profile: profile,
                                          mode: mode, filterEnabled: filterEnabled)
        configuration.allowIncomingFromLocalNetwork = allowIncomingFromLocalNetwork
        self.init(configuration, countryLookup: countryLookup)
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

    static func done(_ action: RuleAction) -> String {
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

    func decide(_ request: ConnectionRequest, now: Date, isOpen: Bool = false) -> Verdict {
        guard let core else { return decideInSwift(request, now: now, isOpen: isOpen) }
        if let verdict = core.decide(request, now: now, isOpen: isOpen) { return verdict }
        Self.log.fault("The Rust rule engine gave no answer: Swift decided")
        return decideInSwift(request, now: now, isOpen: isOpen)
    }

    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "rules")

    static func staysNearby(_ request: ConnectionRequest) -> Bool {
        if request.onLocalSubnet { return true }
        guard let address = request.ip.flatMap(IPAddress.init) else { return false }
        return address.isLoopback || address.isMulticast || address.isBroadcast || address.isLinkLocal
    }

    func heldForCall(_ request: ConnectionRequest) -> Verdict? {
        let cfg = configuration
        guard cfg.callMode, request.direction == .outgoing, request.interface.kind != .loopback,
              request.ip.flatMap(IPAddress.init)?.isLoopback != true,
              let ref = cfg.callModeApps.first(where: { matches(RuleCondition(app: .app($0), direction: .outgoing), request, action: .deny) })
        else { return nil }
        return Verdict(action: .deny, source: .callMode, reason: "Call or game mode is on: new connections of \(ref.name) are blocked until it ends")
    }

    static let maxDataLimitSpan: TimeInterval = 2 * 86_400

    func heldForDataLimit(_ request: ConnectionRequest, now: Date) -> Verdict? {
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
        configuration.speedLimits.first { $0.isActive && $0.covers(request) && matches(RuleCondition(app: .app($0.app), direction: .outgoing), request, action: .deny) }
    }

    func leavesOutsideVPN(_ request: ConnectionRequest) -> Bool {
        request.interface.kind != .vpn && request.interface.kind != .loopback && !Self.staysNearby(request)
    }

    func asksExitCountry(_ request: ConnectionRequest) -> Bool {
        request.direction == .outgoing && request.interface.kind != .loopback && !Self.staysNearby(request)
    }

    func failedGuards(_ request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> [(rule: Rule, reason: String)] {
        let outsideVPN = leavesOutsideVPN(request)
        let asksExit = usesExitCountry && asksExitCountry(request)
        guard outsideVPN || asksExit else { return [] }
        let rules = binding(request, now: now).filter { !excluding.contains($0.id) }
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

    func stoppedByKillSwitch(_ request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> Verdict? {
        guard configuration.vpnKillSwitch, leavesOutsideVPN(request),
              !applicable(for: request, now: now, excluding: excluding).contains(where: { $0.vpn == .exempt && $0.action == .allow })
        else { return nil }
        return Verdict(action: .deny, source: .vpnKillSwitch, reason: "VPN kill switch: this connection would not go through a VPN")
    }

    func applicable(for request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> [Rule] {
        let rules = applicableInSwift(for: request, now: now)
        return excluding.isEmpty ? rules : rules.filter { !excluding.contains($0.id) }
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

    func isLocal(_ request: ConnectionRequest) -> Bool {
        request.isFromLocalNetwork || (request.ip.flatMap(IPAddress.init).map(inExtraRange) ?? false)
    }

    func serverMatches(_ server: ServerMatcher, _ r: ConnectionRequest, whenTimedOut: Bool = false) -> Bool {
        switch server {
        case .any: return true
        case .host(let h): return r.host.map { DomainName.normalize(h) == $0 } ?? false
        case .domain(let d): return r.host.map { DomainName.matches(host: $0, domain: d) } ?? false
        case .cidr(let range): return r.ip.flatMap(IPAddress.init).map(range.reaches) ?? false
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

    func blocklistHit(for request: ConnectionRequest, now: Date, rank: ((BlocklistIndex.Hit) -> Int)? = nil) -> BlocklistIndex.Hit? {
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
        isOpen(configuration.listSchedules[hit.listID], at: now) && isOpen(configuration.listGroupSchedules?[hit.listID], at: now)
            && ((blocklistScopes[hit.listID] ?? .allApps) == .allApps || KnownBrowsers.isBrowser(request.app))
    }

    public static func precedenceOrder(rules: [Rule], blocklists: [Blocklist]) -> [UUID] {
        let (order, lists) = RuleList(rules).precedence()
        let ids = order.map { rules[$0].id }
        return Array(ids[..<lists]) + blocklists.map(\.id) + Array(ids[lists...])
    }

    public func applicableRules(for request: ConnectionRequest, now: Date) -> [Rule] {
        core?.applicable(request, now: now) ?? applicableInSwift(for: request, now: now)
    }

    func applicableInSwift(for request: ConnectionRequest, now: Date) -> [Rule] {
        (usesIndex ? ruleIndex.candidates(for: request) : ruleIndex.allRules).compactMap { candidate in
            guard isInForce(candidate, at: now) else { return nil }
            let rule = current(candidate, at: now)
            return matches(rule.condition, request, action: rule.action, helpers: rule.coversHelpers == true, at: now) ? rule : nil
        }
    }

    func binding(_ request: ConnectionRequest, now: Date) -> [Rule] {
        guard request.app.containerBundleID != nil else { return applicableInSwift(for: request, now: now) }
        return (usesIndex ? ruleIndex.candidates(for: request) : ruleIndex.allRules).compactMap { candidate in
            guard isInForce(candidate, at: now) else { return nil }
            let rule = current(candidate, at: now)
            return matches(rule.condition, request, action: rule.action, helpers: rule.coversHelpers == true, tools: rule.action == .allow, at: now) ? rule : nil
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

    public var needsAncestors: Bool {
        configuration.rules.contains { $0.isEnabled && $0.condition.via != nil && $0.condition.viaAnyDepth == true }
    }

    func isInherited(_ rule: Rule, by request: ConnectionRequest) -> Bool {
        guard rule.coversHelpers == true, !matches(rule.condition, request, action: rule.action) else { return false }
        return rule.action == .allow || !AuditPostureEngine.isSharedSystemHelper(request.app)
    }

    private func isHelper(_ app: AppIdentity, of ref: AppRef, action: RuleAction) -> Bool {
        let isTool = ref.contains(toolIn: app)
        let isStarted = app.responsible.map { ref.matches($0.identity) || action != .allow && (ref.matchesInEitherWorld($0.identity) || ref.isVersion($0.identity) || ref.contains(toolIn: $0.identity)) } ?? false
        guard isTool || isStarted else { return false }
        if action != .allow || (isStarted && configuration.helpersAnyProgram) { return true }
        guard app.signing.isVerified else { return false }
        if let team = ref.teamID { return app.signing.teamID == team }
        return isTool && app.signing.kind == .appleSystem
    }

    public func hasNamedServerRule(for app: AppIdentity, now: Date = Date()) -> Bool {
        core?.namesServer(for: app, now: now) ?? namesServerInSwift(for: app, now: now)
    }

    func namesServerInSwift(for app: AppIdentity, now: Date) -> Bool {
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

    public func matches(_ c: RuleCondition, _ r: ConnectionRequest, action: RuleAction = .allow, helpers: Bool = false, tools: Bool = false, at now: Date? = nil) -> Bool {
        let covers = { (ref: AppRef) in
            ref.matches(r.app) || (action != .allow && (ref.matchesInEitherWorld(r.app) || ref.contains(toolIn: r.app) || ref.isVersion(r.app)))
                || (helpers && isHelper(r.app, of: ref, action: action)) || (tools && ref.contains(toolIn: r.app))
        }
        let programMatches = switch c.app {
        case .any: true
        case .app(let ref): covers(ref)
        case .appleServices: AppleServices.contains(r.app)
        case .developer(let developer): developer.matches(r.app)
        case .group(let id): configuration.appGroups.first { $0.id == id }?.members.contains(where: covers) ?? false
        case .tag(let tag): (tagGroups[tag] ?? []).contains { group in
            now.map { isOpen(appGroupSchedules[group.id], at: $0) } != false && group.members.contains(where: covers)
        }
        }
        guard programMatches else { return false }
        if c.verifiedOnly, !r.app.signing.isVerified || r.app.signing.isDevelopment == true { return false }
        if let owner = c.owner {
            guard let id = r.app.userID, owner.matches(id) else { return false }
        }
        if let activity = c.whileInterface, !activity.matches(configuration.activeInterfaceKinds) { return false }
        if let script = c.script {
            guard let running = r.app.script, running.path == script.path else { return false }
            if action == .allow, !script.isUnchanged(running) { return false }
        }
        if !c.isStarted(r.app, action: action) { return false }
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

}
