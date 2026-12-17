import Foundation
import ENGFCore

extension AppModel {

    public func connectionsInRange(_ range: TrafficRange, applySearch: Bool = false, now: Date = Date()) -> [Connection] {
        let base = connectionsSince(now.addingTimeInterval(-range.duration))
        return applySearch ? base.filter(searchMatcher()) : Array(base)
    }

    func counted(_ connections: [Connection], in range: TrafficRange) -> [Connection] {
        guard flowTrafficSince != nil, let start = ledger.series(range).first?.bucketStart else { return connections }
        let older = connections.indices.filter { connections[$0].firstSeen < start }
        guard !older.isEmpty else { return connections }
        let countsKnown = flowCountsSince.map { $0 <= start } ?? false
        var result = connections
        for (i, moved) in zip(older, flowTraffic.sums(range.resolution, from: start, flows: older.map { FlowTraffic.key(connections[$0].id) })) {
            result[i].bytesReceived = min(moved.received, result[i].bytesReceived)
            result[i].bytesSent = min(moved.sent, result[i].bytesSent)
            if countsKnown { result[i].connectionCount = min(max(moved.opened, 1), result[i].connectionCount) }
        }
        return result
    }

    func sums(of list: ConnectionList, in range: TrafficRange) -> ConnectionSums {
        let start = flowTrafficSince == nil ? nil : ledger.series(range).first?.bucketStart
        return ConnectionSums(list, in: connectionTotals, period: start.map {
            .init(flowTraffic, range.resolution, from: $0, countsOpenings: flowCountsSince.map { [start = $0] in start <= $0 } ?? false)
        })
    }

    func sums(of list: ConnectionList, _ resolution: TrafficResolution, in part: DateInterval) -> ConnectionSums {
        ConnectionSums(list, in: connectionTotals, period: .init(flowTraffic, resolution, from: part.start, to: part.end,
                                                                 countsOpenings: flowCountsSince.map { $0 <= part.start } ?? false))
    }

    func counted(_ list: ConnectionList, _ resolution: TrafficResolution, in part: DateInterval) -> [Connection] {
        zip(list, flowTraffic.sums(resolution, from: part.start, to: part.end, flows: list.keys)).compactMap { connection, moved in
            guard moved.received > 0 || moved.sent > 0 || moved.opened > 0 else { return nil }
            var then = connection
            (then.bytesReceived, then.bytesSent, then.connectionCount) = (moved.received, moved.sent, max(1, moved.opened))
            return then
        }
    }

    private func sums(_ range: TrafficRange, appID: String?, now: Date) -> ConnectionSums {
        let list = connectionsSince(now.addingTimeInterval(-range.duration))
        return sums(of: appID.map { id in list.narrowed { $0.app.id == id } } ?? list, in: range)
    }

    func narrowedList(_ range: TrafficRange, appID: String? = nil, by narrowing: Narrowing) -> ConnectionList {
        var list = connectionsSince(Date().addingTimeInterval(-range.duration))
        let scope = viewScope
        if scope.isActive { list = list.narrowed { scope.matches($0) } }
        if let appID { list = list.narrowed { $0.app.id == appID } }
        return narrowed(list, by: narrowing)
    }

    public func connectionsSince(_ date: Date) -> ConnectionList {
        let list = connections
        var low = 0, high = list.count
        while low < high {
            let mid = (low + high) / 2
            if list[mid].lastSeen >= date { low = mid + 1 } else { high = mid }
        }
        return list[..<low]
    }

    public var filteredConnections: [Connection] { connectionsInRange(monitorRange, applySearch: true) }

    public func searchMatcher(_ parsed: ConnectionQuery? = nil) -> (Connection) -> Bool {
        let query = parsed ?? ConnectionQuery.parse(searchText)
        guard !query.isEmpty else { return { _ in true } }
        var context = ConnectionQuery.Context(showLocations: settings.showLocations, searchesInterface: monitorShowsInterface,
                                              resolvedHosts: resolvedHosts)
        if query.needsNames {
            context.ruleNames = Dictionary(rules.map { ($0.id, ruleTitle($0)) }, uniquingKeysWith: { first, _ in first })
            context.listNames = Dictionary(blocklists.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        }
        return { query.matches($0, in: context) }
    }

    public func matchesSearch(_ c: Connection) -> Bool { searchMatcher()(c) }

    struct Narrowing: Equatable {
        var filter = MonitorFilter()
        var hidesLoopback = false
        var search = ""

        var isActive: Bool { filter.isActive || !search.isEmpty }
    }

    func narrowing(search: String) -> Narrowing {
        Narrowing(filter: monitorFilter, hidesLoopback: settings.monitorHidesLoopback, search: ConnectionQuery.parse(search).key)
    }

    func narrowed(_ list: ConnectionList, by narrowing: Narrowing) -> ConnectionList {
        let query = ConnectionQuery.parse(narrowing.search)
        guard narrowing.isActive || narrowing.hidesLoopback else { return list }
        let searched = query.isEmpty ? list : list.narrowed(searchMatcher(query))
        return filtered(searched, undecided: monitorFilter.decision == .undecided ? undecidedKeys(among: searched) : [])
    }

    func filtered(_ list: ConnectionList, undecided: Set<UInt64>) -> ConnectionList {
        let filter = monitorFilter
        var visible = filter.isActive ? list.narrowed(filter.accepts) : list
        if filter.decision == .undecided { visible = visible.narrowed { undecided.contains(FlowTraffic.key($0.id)) } }
        if settings.monitorHidesLoopback { visible = visible.narrowed { !ListeningSocket.isLoopback($0.endpoint.ip) } }
        return visible
    }

    func searchCompletions(for text: String, in fields: [ConnectionQuery.Field] = AppModel.searchFields) -> [ConnectionQuery.Completion] {
        ConnectionQuery.completions(for: text, across: fields) { self.monitorSearchValues($0) }
    }

    public func monitorSearchCompletions() -> [ConnectionQuery.Completion] { searchCompletions(for: searchText) }

    static let searchFields: [ConnectionQuery.Field] = [.network, .app, .interface, .country, .host, .city, .state, .verdict, .proto, .port, .user,
                                                        .dir, .ip, .rule, .list]
    static let logSearchFields = searchFields.filter { $0 != .city && $0 != .state }

    func acceptFirstSearchCompletion(in fields: [ConnectionQuery.Field] = AppModel.searchFields) -> Bool {
        guard let first = searchCompletions(for: searchText, in: fields).first, first.text != searchText else { return false }
        searchText = first.text
        return true
    }

    private func monitorSearchValues(_ field: ConnectionQuery.Field) -> [ConnectionQuery.Candidate] {
        let now = Date(), isMonitor = route == .networkMonitor
        if let cached = searchValueCache[field], cached.isMonitor == isMonitor, now.timeIntervalSince(cached.at) < Self.searchValueLifetime {
            return cached.values
        }
        let values = ConnectionQuery.candidates(field.fixedValues ?? searchValues(field, in: isMonitor ? monitorConnections(now: now) : connections))
        searchValueCache[field] = (isMonitor, now, values)
        return values
    }

    private func searchValues(_ field: ConnectionQuery.Field, in connections: ConnectionList) -> [String] {
        switch field {
        case .verdict, .dir, .proto, .network, .state, .user: return field.fixedValues ?? []
        case .interface:
            let interfaces = connections.map(\.interface).filter { !$0.name.isEmpty && $0.name != "unknown" }
            return interfaces.map(\.name) + interfaces.compactMap { $0.kind == .other ? nil : $0.displayName.split(separator: " ").first.map(String.init) }
        case .rule:
            let titles = Dictionary(rules.map { ($0.id, ruleTitle($0)) }, uniquingKeysWith: { first, _ in first })
            return connections.compactMap { $0.verdict.matchedRuleID.flatMap { titles[$0] } }
        case .list:
            let names = Dictionary(blocklists.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
            return connections.compactMap { $0.verdict.matchedBlocklistID.flatMap { names[$0] } }
        case .app: return connections.map(\.app.name)
        case .host: return connections.compactMap { $0.endpoint.host ?? resolvedHosts[$0.endpoint.ip] }
        case .ip: return connections.map(\.endpoint.ip)
        case .port: return connections.flatMap { [PortServices.name(for: $0.servicePort), String($0.servicePort)].compactMap { $0 } }
        case .country: return settings.showLocations ? connections.compactMap { $0.endpoint.geo?.country } : []
        case .city: return settings.showLocations ? connections.compactMap { $0.endpoint.geo?.city } : []
        }
    }

    public func connectionGroups(by grouping: ConnectionGrouping, range: TrafficRange? = nil, applySearch: Bool = true) -> [ConnectionGroup] {
        let list = connectionsInRange(range ?? monitorRange, applySearch: applySearch)
        var buckets: [String: [Connection]] = [:]
        var order: [String] = []
        func key(_ c: Connection) -> String {
            switch grouping {
            case .apps: c.app.id
            case .domains: DomainName.baseDomain(of: c.endpoint.displayHost)
            case .countries: c.endpoint.geo?.countryCode ?? "??"
            case .direction: c.direction.rawValue
            case .network: ConnectionGrouping.networkKey(c.endpoint)
            case .helper: ConnectionGrouping.helperKey(c.app)
            case .flat: c.id
            }
        }
        for c in list { let k = key(c); if buckets[k] == nil { order.append(k) }; buckets[k, default: []].append(c) }
        return order.map { k in
            let cs = buckets[k]!
            let first = cs[0]
            let title: String
            switch grouping {
            case .apps: title = first.app.name
            case .domains: title = k
            case .countries: title = first.endpoint.geo?.country ?? "Unknown location"
            case .direction: title = first.direction.title
            case .network: title = ConnectionGrouping.networkTitle(k)
            case .helper: title = ConnectionGrouping.helperTitle(first.app)
            case .flat: title = first.endpoint.displayHost
            }
            let location = GroupLocation.text(for: cs, groupedByCountry: grouping == .countries)
            return ConnectionGroup(id: "\(grouping.rawValue):\(k)", grouping: grouping, title: title,
                                   app: grouping == .apps ? first.app : nil, countryCode: grouping == .countries ? k : nil, connections: cs,
                                   bytesSent: cs.reduce(0) { $0 + $1.bytesSent }, bytesReceived: cs.reduce(0) { $0 + $1.bytesReceived },
                                   totalConnections: cs.reduce(0) { $0 + $1.connectionCount }, lastSeen: cs.map(\.lastSeen).max() ?? .distantPast,
                                   isLive: cs.contains { $0.isLive }, verdict: aggregate(cs), locationSummary: location)
        }
    }

    func aggregate(_ cs: [Connection]) -> RuleBadge.Kind {
        let denied = cs.filter(\.isDenied).count
        return denied == 0 ? .allowed : (denied == cs.count ? .denied : .mixed)
    }

    public func connection(id: String?) -> Connection? {
        _ = connections
        return id.flatMap { flows[$0] }
    }

    func refreshListening() async {
        guard let listeningScanner else { return }
        let found = await listeningScanner()
        if found != listeningSockets { listeningSockets = found }
    }

    func monitorConnections(now: Date = Date()) -> ConnectionList {
        let base: ConnectionList
        if let span = monitorSpan {
            base = connectionsSince(span.start).narrowed { TimeSpan.touches(span, first: $0.firstSeen, last: $0.lastSeen) }
        } else {
            base = connectionsSince(now.addingTimeInterval(-monitorRange.duration))
        }
        return viewScope.isActive ? base.narrowed { viewScope.matches($0, now: now) } : base
    }

    public var monitorSummary: String {
        let list = monitorConnections()
        let apps = Set(list.map(\.app.id)).count
        let undecided = undecidedKeys(among: list).count
        return "\(apps) \(apps == 1 ? "app" : "apps"), \(list.count) \(list.count == 1 ? "connection" : "connections"), "
            + (undecided > 0 ? "\(undecided) undecided, " : "") + (monitorSpan.map(TimeSpan.text) ?? monitorRange.title.lowercased())
    }


    public func rules(in group: RuleGroup) -> [Rule] {
        rules.filter { $0.groupID == group.id }.sorted { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.createdAt < $1.createdAt }
    }

    public func group(id: UUID) -> RuleGroup? { groups.first { $0.id == id } }
    public func rule(id: UUID?) -> Rule? { id.flatMap(index(ofRule:)).map { rules[$0] } }
    public var defaultGroup: RuleGroup? {
        groups.first { $0.name == "My Rules" } ?? groups.first
    }

    public func ruleGroup(forNewRuleOf app: AppIdentity) -> RuleGroup? {
        let filledByEngf: Set<UUID> = [Scanners.groupID, ServiceCatalog.groupID, AppleServices.groupID, LocalDiscovery.groupID]
        let own = rules(for: app).filter { if case .app = $0.condition.app { true } else { false } }
        let candidates = own.sorted { $0.createdAt > $1.createdAt }.lazy.compactMap { self.group(id: $0.groupID) }
        return candidates.first { g in
            g.isEnabled && (self.activeProfile?.enabledGroupIDs.contains(g.id) ?? true) && !filledByEngf.contains(g.id)
        } ?? defaultGroup
    }

    func group(forAnswer decision: AlertDecision, to app: AppIdentity) -> RuleGroup? {
        guard decision.onlyThisProfile == true, let profile = activeProfile else { return ruleGroup(forNewRuleOf: app) }
        let name = "Only in \(profile.name)"
        let own = groups.first { group in
            group.name == name && profiles.allSatisfy { $0.enabledGroupIDs.contains(group.id) == ($0.id == profile.id) }
        }
        return own ?? addGroup(name: name)
    }

    public func ruleTitle(_ rule: Rule) -> String { naming(rule, rule.displayName(appGroups: appGroups)) }
    public func ruleSentence(_ rule: Rule) -> String { naming(rule, rule.title(appGroups: appGroups)) }

    private func naming(_ rule: Rule, _ text: String) -> String {
        var text = text
        if case .group = rule.condition.server {
            text = text.replacingOccurrences(of: ServerMatcher.group(UUID()).phrase, with: serverText(rule.condition.server))
        }
        if case .group(let id) = rule.condition.port {
            let name = portGroups.first { $0.id == id }.map { "port group “\($0.name)”" } ?? "a missing port group"
            text = text.replacingOccurrences(of: "a port group", with: name)
        }
        if let route = rule.routeVia, case .profileNetwork = route {
            text = text.replacingOccurrences(of: "via \(route.phrase)", with: "via \(routeText(route))")
        }
        return text
    }

    public func routeText(_ route: RouteTarget) -> String {
        guard case .profileNetwork(let id) = route else { return route.phrase }
        guard let profile = profiles.first(where: { $0.id == id }) else { return "the network of a deleted profile" }
        return networks(of: id).isEmpty ? "the network of \(profile.name) (none known on this Mac)" : "the network of \(profile.name)"
    }

    public var ruleSuggestions: [RuleSuggestion] {
        refreshAnalysisCache()
        if let cached = analysisCache.suggestions { return cached }
        let fresh = RuleAnalyzer.suggestions(rules: enforcedRules, groups: groups, profiles: profiles, blocked: enabledBlocklistIndex(),
                                              appInstalled: appInstalled,
                                              codeHashes: { codeHashCache.answer(for: $0) },
                                              order: evaluationOrder, appGroups: appGroups,
                                              unusedAfterDays: settings.unusedRuleDays)
            .filter { !BuiltInRules.isBuiltIn(ruleID: $0.ruleID) }
        analysisCache.suggestions = fresh
        analysisCache.byRule = Dictionary(fresh.map { ($0.ruleID, $0.kind) }, uniquingKeysWith: { a, _ in a })
        return fresh
    }
    public func suggestion(for rule: Rule) -> RuleSuggestionKind? {
        _ = ruleSuggestions
        return analysisCache.byRule[rule.id]
    }
    public func explanation(for rule: Rule) -> String {
        refreshAnalysisCache()
        if let text = analysisCache.explanations[rule.id] { return text }
        let enforced = enforcedRules
        let comparison = analysisCache.comparison ?? RuleComparison(enforced, groups: groups, appGroups: appGroups, profiles: profiles,
                                                                    blocked: enabledBlocklistIndex(), order: evaluationOrder)
        analysisCache.comparison = comparison
        let text = RuleAnalyzer.explanation(for: enforced.first { $0.id == rule.id } ?? rule, in: comparison, appInstalled: appInstalled)
        analysisCache.explanations[rule.id] = text
        return text
    }

    private func enabledBlocklistIndex() -> BlocklistIndex {
        let scheduled = listSchedules
        var enabled = enforcedBlocklists.filter { $0.isEnabled && (!isTopToBottom || ($0.scope == .allApps && scheduled[$0.id] == nil)) }
        if let order = evaluationOrder {
            let positions = Dictionary(order.enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: { first, _ in first })
            enabled.sort { (positions[$0.id] ?? .max) < (positions[$1.id] ?? .max) }
        }
        let index = BlocklistIndexCache.shared.index(for: enabled)
        redundancyIndex = index
        return index
    }

    private static let analysisMaxAge: TimeInterval = 300

    private func refreshAnalysisCache() {
        _ = (rules, groups, appGroups, codeHashRevision)
        let now = Date()
        guard analysisCache.revision != analysisRevision || now.timeIntervalSince(analysisCache.computedAt) > Self.analysisMaxAge else { return }
        analysisCache = AnalysisCache(revision: analysisRevision, computedAt: now)
    }
    public func profilesIncluding(group: RuleGroup) -> [Profile] { profiles.filter { $0.enabledGroupIDs.contains(group.id) } }
    public func profileSummary(for group: RuleGroup) -> String {
        let ps = profilesIncluding(group: group)
        return ps.count == profiles.count ? "All profiles" : (ps.isEmpty ? "No profiles" : ps.map(\.name).joined(separator: ", "))
    }

    public func matchedRule(for c: Connection) -> MatchedRuleInfo {
        let v = c.verdict
        if let id = v.matchedRuleID, let r = rule(id: id) {
            let g = group(id: r.groupID)?.name ?? "Rules"
            return MatchedRuleInfo(title: ruleSentence(r), meta: "\(g), \(Formatting.count(r.matchCount)) matches, since \(Formatting.shortDate(r.createdAt))",
                                   ruleID: r.id, blocklistID: nil, action: r.action)
        }
        if let id = v.matchedBlocklistID, let b = blocklists.first(where: { $0.id == id }) {
            let today = b.isReportOnly ? "would have blocked today, report only" : "blocked today"
            return MatchedRuleInfo(title: v.reason, meta: "Blocklist “\(b.name)”, \(Formatting.count(b.blockedToday)) \(today)", ruleID: nil, blocklistID: id, action: .deny)
        }
        return MatchedRuleInfo(title: v.reason, meta: "No rule, \(mode.longTitle)", ruleID: nil, blocklistID: nil, action: v.action)
    }


    public func applications(applySearch: Bool = false) -> [ApplicationSummary] {
        let totals = connectionTotals.byApplication()
        countRules(for: totals.map(\.app))
        var out = totals.map { t in
            ApplicationSummary(app: t.app, ruleCount: ruleCount(for: t.app), flowCount: t.flows, totalConnections: t.connections,
                               allowedCount: t.connections - t.denied, deniedCount: t.denied, bytesSent: t.bytesSent, bytesReceived: t.bytesReceived,
                               lastSeen: t.lastSeen, isLive: t.isLive, verdict: t.deniedFlows == 0 ? .allowed : t.deniedFlows == t.flows ? .denied : .mixed)
        }
        if applySearch { out = searched(out) }
        return out.sorted { ($0.lastSeen ?? .distantPast) > ($1.lastSeen ?? .distantPast) }
    }

    var connectionTotals: ConnectionTotals {
        let connections = connections
        if !isTotalled {
            totals.removeAll()
            totals.put(connections)
            isTotalled = true
        }
        return totals
    }

    func searched(_ list: [ApplicationSummary]) -> [ApplicationSummary] {
        let q = searchText.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return list }
        let groups = appGroups.filter { $0.name.lowercased().contains(q) }
        return list.filter { summary in
            summary.app.name.lowercased().contains(q) || (summary.app.bundleID ?? "").lowercased().contains(q)
                || groups.contains { $0.contains(summary.app) }
        }
    }

    func ruleCount(for app: AppIdentity) -> Int {
        countRules(for: [app])
        return ruleLookup?.counts[app] ?? 0
    }

    private func countRules(for apps: [AppIdentity]) {
        let known = ruleLookup?.revision == analysisRevision ? ruleLookup?.counts ?? [:] : [:]
        let new = apps.filter { known[$0] == nil }
        guard !new.isEmpty else { return }
        let counts = ruleList.counts(naming: new)
        for (app, count) in zip(new, counts) { ruleLookup?.counts[app] = count }
    }

    private var ruleList: RuleList {
        let (rules, appGroups) = (rules, appGroups)
        if let ruleLookup, ruleLookup.revision == analysisRevision, ruleLookup.list.count == rules.count { return ruleLookup.list }
        let list = RuleList(rules, appGroups: appGroups)
        ruleLookup = (analysisRevision, list, [:])
        return list
    }

    public func rules(for app: AppIdentity) -> [Rule] {
        let rules = rules
        return ruleList.naming(app).map { rules[$0] }
    }

    public func rulesAffecting(_ app: AppIdentity) -> [Rule] {
        let inProfile = activeProfile?.enabledGroupIDs
        let live = Set(groups.filter { $0.isEnabled && inProfile?.contains($0.id) != false }.map(\.id))
        let rules = rules
        let affecting = ruleList.reaching(app).filter { live.contains(rules[$0].groupID) }
        guard let order = evaluationOrder else { return affecting.map { rules[$0] } }
        let position = Dictionary(order.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        return affecting.sorted { (position[rules[$0].id] ?? .max, $0) < (position[rules[$1].id] ?? .max, $1) }.map { rules[$0] }
    }

    func developerName(team: String) -> String? {
        connections.lazy.map(\.app.signing).first { $0.teamID == team && $0.signerName != nil }?.signerName
    }

    public func rules(targeting group: AppGroup) -> [Rule] {
        rules.filter { if case .group(let id) = $0.condition.app { id == group.id } else { false } }
    }

    public func appWideCondition(for app: AppIdentity, action: RuleAction) -> RuleCondition {
        RuleCondition(app: .app(app.ref()), server: .any, port: .any, transport: .any,
                      direction: action == .deny ? .both : .outgoing, interface: .any)
    }

    public func appWideRule(for app: AppIdentity, action: RuleAction) -> Rule? {
        let cond = appWideCondition(for: app, action: action)
        return rules.first { $0.lifetime == .forever && $0.condition == cond && $0.action != .pass }
    }

    public func countryStats(range: TrafficRange = .h24, appID: String? = nil, now: Date = Date()) -> [CountryStat] {
        Self.countries(sums(range, appID: appID, now: now))
    }

    private static func countries(_ sums: ConnectionSums) -> [CountryStat] {
        sums.by(.country).compactMap(CountryStat.init).sorted(by: CountryStat.isBusier)
    }

    private static func destinations(_ sums: ConnectionSums, showLocations: Bool) -> [DestinationStat] {
        sums.by(.peer).map {
            DestinationStat(host: $0.sample.endpoint.displayHost, countryCode: showLocations ? ($0.sample.endpoint.geo?.countryCode ?? "??") : "??",
                            connections: $0.connections, denied: $0.denied > 0)
        }
        .sorted { ($1.connections, $0.host) < ($0.connections, $1.host) }
    }

    static func applicationTraffic(from sums: ConnectionSums) -> [AppTraffic] {
        sums.by(.app).map { AppTraffic(app: $0.sample.app, bytesIn: $0.bytesReceived, bytesOut: $0.bytesSent) }
            .sorted { $0.total != $1.total ? $0.total > $1.total : $0.app.id < $1.app.id }
    }

    static func trafficReport(from sums: ConnectionSums, range: TrafficRange, appID: String?, showLocations: Bool) -> TrafficReport {
        var totals = TrafficTotals()
        if let all = sums.by(.all).first {
            (totals.bytesIn, totals.bytesOut, totals.connections, totals.denied) = (all.bytesReceived, all.bytesSent, all.connections, all.denied)
        }
        return TrafficReport(range: range, appID: appID, samples: [], totals: totals, topApps: Array(applicationTraffic(from: sums).prefix(5)),
                             topDestinations: Array(destinations(sums, showLocations: showLocations).prefix(7)), countries: showLocations ? countries(sums) : [])
    }


    public func trafficSeries(for range: TrafficRange, appID: String? = nil, now: Date = Date()) -> [TrafficSample] {
        _ = trafficRevision
        return ledger.series(range, appID: appID, now: now)
    }

    public func trafficReport(range: TrafficRange, appID: String? = nil) -> TrafficReport {
        _ = trafficRevision
        refreshTrafficCache()
        let key = TrafficCache.Key(range: range, appID: appID)
        if let hit = trafficCache.reports[key] { return hit }
        let report = makeTrafficReport(range: range, appID: appID, now: Date())
        trafficCache.reports[key] = report
        return report
    }

    func trafficContext(range: TrafficRange, appID: String?) -> TrafficContext {
        let report = trafficReport(range: range, appID: appID)
        let key = TrafficCache.Key(range: range, appID: appID)
        if let hit = trafficCache.contexts[key] { return hit }
        let context = ledger.context(range, samples: report.samples, appID: appID)
        trafficCache.contexts[key] = context
        return context
    }

    func allApplicationTraffic(range: TrafficRange, appID: String?) -> [AppTraffic] {
        _ = trafficRevision
        refreshTrafficCache()
        return ledger.topApps(range, limit: 500).filter { appID == nil || $0.app.id == appID }
    }

    func applicationTraffic(between start: Date, and end: Date, limit: Int) -> [AppTraffic] {
        _ = trafficRevision
        refreshTrafficCache()
        return ledger.topApps(between: start, and: end, limit: limit)
    }

    public func trafficApplications(range: TrafficRange) -> [AppIdentity] {
        _ = trafficRevision
        refreshTrafficCache()
        if let hit = trafficCache.appChoices[range] { return hit }
        var seen = Set<String>()
        let choices = (ledger.topApps(range, limit: 500).map(\.app) + connections.map(\.app))
            .filter { seen.insert($0.id).inserted }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        trafficCache.appChoices[range] = choices
        return choices
    }

    private func refreshTrafficCache() {
        _ = connections
        if trafficCache.version != dataVersion { trafficCache = TrafficCache(version: dataVersion) }
    }

    func makeTrafficReport(range: TrafficRange, appID: String?, now: Date) -> TrafficReport {
        let sums = sums(range, appID: appID, now: now), showLocations = settings.showLocations
        let top = appID == nil ? ledger.topApps(range, now: now) : ledger.topApps(range, limit: 50, now: now).filter { $0.app.id == appID }
        return TrafficReport(range: range, appID: appID, samples: ledger.series(range, appID: appID, now: now),
                             totals: ledger.totals(range, appID: appID, now: now), topApps: top,
                             topDestinations: Array(Self.destinations(sums, showLocations: showLocations).prefix(7)),
                             countries: showLocations ? Self.countries(sums) : [])
    }

    public func recentlyDenied(limit: Int = 3) -> [Connection] {
        Array(connections.lazy.filter(\.isDenied).prefix(limit))
    }

    public func deniedCount(last interval: TimeInterval, now: Date = Date()) -> Int {
        connectionsSince(now.addingTimeInterval(-interval)).count(where: \.isDenied)
    }


    public func checkBlocklists(_ query: String) -> BlocklistCheck {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { checkIndexes = [:]; return .empty }
        let isIP = IPAddress(q) != nil
        var held: [BlocklistVersion: BlocklistIndex] = checkIndexes
        func hit(in list: Blocklist) -> BlocklistEntry? {
            let index = held[list.version] ?? BlocklistIndexCache.shared.index(for: [list])
            held[list.version] = index
            guard let h = index.match(host: isIP ? nil : q, ip: isIP ? q : nil) else { return nil }
            return list.entries.first { $0.value == h.entry }
        }
        defer { checkIndexes = held }
        for list in blocklists where list.isEnabled { if let e = hit(in: list) { return .blocked(listName: list.name, entry: e.value) } }
        for list in blocklists where !list.isEnabled { if hit(in: list) != nil { return .onDisabledList(listName: list.name) } }
        return .clear
    }

    public func profileSummary(for list: Blocklist) -> String {
        let ps = profiles.filter { $0.enabledBlocklistIDs.contains(list.id) }
        return ps.count == profiles.count ? "All profiles" : (ps.isEmpty ? "No profiles" : ps.map(\.name).joined(separator: ", "))
    }
    public func exceptions(for list: Blocklist) -> [Rule] { rules.filter { $0.exceptionForBlocklistID == list.id } }

    public var blocklistTotals: (lists: Int, activeEntries: Int, blockedToday: Int) {
        let on = blocklists.filter(\.isEnabled)
        return (blocklists.count, on.reduce(0) { $0 + $1.entryCount }, on.reduce(0) { $0 + $1.blockedToday })
    }
}
