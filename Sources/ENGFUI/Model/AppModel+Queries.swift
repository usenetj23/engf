import Foundation
import ENGFCore

extension AppModel {

    public func connectionsInRange(_ range: TrafficRange, applySearch: Bool = false, now: Date = Date()) -> [Connection] {
        let recent = connectionsSince(now.addingTimeInterval(-range.duration))
        guard applySearch else { return Array(recent) }
        return recent.filter(searchMatcher())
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

    var monitorPeriod: TrafficRange { viewScope.limit(of: monitorSpan == nil ? monitorRange : nil) ?? monitorRange }

    func movedInMonitor(_ connection: Connection, now: Date = Date()) -> MonitorRow.Moved? {
        moved(by: ConnectionList([connection]), in: .make(range: monitorPeriod, span: monitorSpan, now: now))[ConnectionKey.of(connection.id)]
    }

    func moved(by list: ConnectionList, in columns: MonitorChartColumns) -> [UInt64: MonitorRow.Moved] {
        guard flowTrafficSince != nil, let start = columns.edges.first, let end = columns.edges.last else { return [:] }
        let reaching = list.indices.filter { list.shared(at: $0).connection.firstSeen < start || list.shared(at: $0).connection.lastSeen >= end }
        guard !reaching.isEmpty else { return [:] }
        let countsKnown = flowCountsSince.map { $0 <= start } ?? false
        let keys = reaching.map { list.shared(at: $0).storedKey }
        var result: [UInt64: MonitorRow.Moved] = [:]
        result.reserveCapacity(keys.count)
        for (i, sum) in zip(reaching, flowTraffic.sums(columns.resolution, from: start, to: end, flows: keys)) {
            let shared = list.shared(at: i), count = shared.connection.connectionCount
            result[shared.key] = .init(sent: min(sum.sent, shared.connection.bytesSent), received: min(sum.received, shared.connection.bytesReceived),
                                       opened: countsKnown ? min(max(sum.opened, 1), count) : count)
        }
        return result
    }

    func sums(of list: ConnectionList, in range: TrafficRange) -> ConnectionSums {
        let start = flowTrafficSince == nil ? nil : ledger.series(range).first?.bucketStart
        return ConnectionSums(list, in: connectionTotals, period: start.map { start in
            .init(flowTraffic, range.resolution, from: start, countsOpenings: flowCountsSince.map { $0 <= start } ?? false)
        })
    }

    func sums(of list: ConnectionList, _ resolution: TrafficResolution, in part: DateInterval) -> ConnectionSums {
        ConnectionSums(list, in: connectionTotals, period: .init(flowTraffic, resolution, from: part.start, to: part.end,
                                                                 countsOpenings: flowCountsSince.map { $0 <= part.start } ?? false))
    }

    func counted(_ list: ConnectionList, _ resolution: TrafficResolution, in part: DateInterval) -> [Connection] {
        zip(list, flowTraffic.sums(resolution, from: part.start, to: part.end, flows: list.storedKeys)).compactMap { connection, moved in
            var then = connection
            then.bytesReceived = min(moved.received, connection.bytesReceived)
            then.bytesSent = min(moved.sent, connection.bytesSent)
            guard then.bytesReceived > 0 || then.bytesSent > 0 || moved.opened > 0 else { return nil }
            then.connectionCount = max(1, min(moved.opened, connection.connectionCount))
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
        let newestFirst = connections
        return newestFirst[..<newestFirst.partitionPoint { $0.lastSeen < date }]
    }

    public var filteredConnections: [Connection] { connectionsInRange(monitorRange, applySearch: true) }

    public func searchMatcher(_ parsed: ConnectionQuery? = nil) -> (Connection) -> Bool {
        let query = parsed ?? ConnectionQuery.parse(searchText)
        guard !query.isEmpty else { return { _ in true } }
        let context = searchContext(for: query)
        return { query.matches($0, in: context) }
    }

    func searchContext(for query: ConnectionQuery) -> ConnectionQuery.Context {
        var context = ConnectionQuery.Context(showLocations: settings.showLocations, searchesInterface: monitorShowsInterface,
                                              resolvedHosts: resolvedHosts)
        if query.needsNames {
            context.ruleNames = Dictionary(rules.map { ($0.id, ruleTitle($0)) }, uniquingKeysWith: { first, _ in first })
            context.listNames = Dictionary(blocklists.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        }
        return context
    }

    func searched(_ list: ConnectionList, by query: ConnectionQuery) -> ConnectionList {
        query.isEmpty ? list : searchHistory.narrowed(list, by: query, in: searchContext(for: query))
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
        let searched = searched(list, by: query)
        return filtered(searched, undecided: monitorFilter.decision == .undecided ? undecidedKeys(among: searched) : [])
    }

    func filtered(_ list: ConnectionList, undecided: Set<UInt64>) -> ConnectionList {
        let filter = monitorFilter
        var visible = filter.isActive ? list.narrowed(filter.test) : list
        if filter.decision == .undecided { visible = visible.narrowed { undecided.contains(ConnectionKey.of($0.id)) } }
        if settings.monitorHidesLoopback { visible = visible.narrowed { !ListeningSocket.isLoopback($0.endpoint.ip) } }
        return visible
    }

    func searchCompletions(for text: String, in fields: [ConnectionQuery.Field] = AppModel.searchFields) -> [ConnectionQuery.Completion] {
        ConnectionQuery.completions(for: text, across: fields) { self.monitorSearchValues($0) }
    }

    public func monitorSearchCompletions() -> [ConnectionQuery.Completion] { searchCompletions(for: searchText) }

    static let searchFields: [ConnectionQuery.Field] = [.network, .app, .interface, .country, .host, .service, .city, .state, .verdict, .proto, .port, .user,
                                                        .dir, .ip, .rule, .list]
    static let logSearchFields = searchFields.filter { $0 != .city && $0 != .state }

    func acceptFirstSearchCompletion(in fields: [ConnectionQuery.Field] = AppModel.searchFields) -> Bool {
        guard let first = searchCompletions(for: searchText, in: fields).first, first.text != searchText else { return false }
        searchText = first.text
        return true
    }

    private func monitorSearchValues(_ field: ConnectionQuery.Field) -> [ConnectionQuery.Candidate] {
        let now = Date(), isMonitor = route == .networkMonitor
        if let cached = searchValueCache[field], cached.isMonitor == isMonitor, !Due.isDue(cached.at, every: Self.searchValueLifetime, now: now) {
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
        case .service: return connections.compactMap { ServiceNames.name(of: $0.endpoint.host) }
        case .ip: return connections.map(\.endpoint.ip)
        case .port: return connections.flatMap { [PortServices.name(for: $0.servicePort), String($0.servicePort)].compactMap { $0 } }
        case .country: return settings.showLocations ? connections.compactMap { $0.endpoint.geo?.countryTitle } : []
        case .city: return settings.showLocations ? connections.compactMap { $0.endpoint.geo?.city } : []
        }
    }

    public func connectionGroups(by grouping: ConnectionGrouping, range: TrafficRange? = nil, applySearch: Bool = true) -> [ConnectionGroup] {
        ConnectionGroup.grouping(connectionsInRange(range ?? monitorRange, applySearch: applySearch), by: grouping)
    }

    public func connection(id: String?) -> Connection? {
        _ = connections.count
        return id.flatMap { flows[$0] }
    }

    func refreshListening() async {
        guard let listeningScanner, let found = await listeningScanner() else { return }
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
        let shown = monitorConnections()
        let appCount = Set(shown.map(\.app.id)).count
        let undecided = undecidedKeys(among: shown).count
        var parts = [tr("\(appCount) apps"), tr("\(shown.count) connections")]
        if undecided > 0 { parts.append(tr("\(undecided) undecided")) }
        parts.append(monitorSpan.map(TimeSpan.text) ?? monitorRange.phrase)
        return parts.joined(separator: ", ")
    }


    public func rules(in group: RuleGroup) -> [Rule] {
        rules.filter { $0.groupID == group.id }.sorted { ($0.sortOrder, $0.createdAt) < ($1.sortOrder, $1.createdAt) }
    }

    public func group(id: UUID) -> RuleGroup? { groups.first { $0.id == id } }
    public func rule(id: UUID?) -> Rule? { id.flatMap(index(ofRule:)).map { rules[$0] } }
    public var defaultGroup: RuleGroup? { groups.first { $0.name == OwnGroupName.mine.rawValue } ?? groups.first }

    static let groupsFilledByEngf: Set<UUID> = [Scanners.groupID, ServiceCatalog.groupID, NewAppLedger.group.id, AppleServices.groupID, LocalDiscovery.groupID]

    public func ruleGroup(forNewRuleOf app: AppIdentity) -> RuleGroup? {
        let own = rules(for: app).filter { if case .app = $0.condition.app { true } else { false } }
        let candidates = own.sorted { $0.createdAt > $1.createdAt }.lazy.compactMap { self.group(id: $0.groupID) }
        return candidates.first { g in
            g.isEnabled && (self.activeProfile?.enabledGroupIDs.contains(g.id) ?? true) && !Self.groupsFilledByEngf.contains(g.id)
        } ?? defaultGroup
    }

    func group(forAnswer decision: AlertDecision, to app: AppIdentity) -> RuleGroup? {
        guard decision.onlyThisProfile == true, let profile = activeProfile else { return ruleGroup(forNewRuleOf: app) }
        let name = stored("Only in \(profile.name)")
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
            let name = portGroups.first { $0.id == id }.map { tr("port group “\($0.name)”") } ?? tr("a missing port group")
            text = text.replacingOccurrences(of: PortMatcher.group(id).title, with: name)
        }
        if let route = rule.routeVia, route.isNamedByTheApp, let range = text.range(of: route.phrase, options: .backwards) {
            text.replaceSubrange(range, with: routeText(route))
        }
        return text
    }

    public func routeText(_ route: RouteTarget) -> String {
        if case .vpn(let id?) = route {
            return vpnServices.first { $0.id == id }.map { tr("the VPN \($0.name)") } ?? tr("a VPN not set up on this Mac")
        }
        guard case .profileNetwork(let id) = route else { return route.phrase }
        guard let profile = profiles.first(where: { $0.id == id }) else { return tr("the network of a deleted profile") }
        return networks(of: id).isEmpty ? tr("the network of \(profile.title) (none known on this Mac)") : tr("the network of \(profile.title)")
    }

    public var ruleSuggestions: [RuleSuggestion] {
        refreshAnalysisCache()
        if let cached = analysisCache.suggestions { return cached }
        let limits = Set(rules.lazy.filter { $0.mark == .limitedModel }.map(\.id))
        let fresh = RuleAnalyzer.suggestions(rules: enforcedRules, groups: groups, profiles: profiles, blocked: enabledBlocklistIndex(),
                                              followsAliases: settings.blocklistsFollowAliases, appInstalled: appInstalled,
                                              codeHashes: { codeHashCache.answer(for: $0) },
                                              order: evaluationOrder, appGroups: appGroups,
                                              unusedAfterDays: settings.unusedRuleDays)
            .filter { !BuiltInRules.isBuiltIn(ruleID: $0.ruleID) && !($0.kind == .idlePriority && limits.contains($0.ruleID)) }
        lastRuleSuggestions = fresh
        analysisCache.suggestions = fresh
        analysisCache.byRule = Dictionary(fresh.map { ($0.ruleID, $0.kind) }, uniquingKeysWith: { first, _ in first })
        return fresh
    }

    public func suggestion(for rule: Rule) -> RuleSuggestionKind? {
        ruleSuggestions.isEmpty ? nil : analysisCache.byRule[rule.id]
    }

    public func explanation(for rule: Rule) -> String {
        refreshAnalysisCache()
        if let known = analysisCache.explanations[rule.id] { return known }
        let enforced = enforcedRules
        let comparison = analysisCache.comparison ?? RuleComparison(enforced, groups: groups, appGroups: appGroups, profiles: profiles,
                                                                    blocked: enabledBlocklistIndex(),
                                                                    followsAliases: settings.blocklistsFollowAliases, order: evaluationOrder)
        analysisCache.comparison = comparison
        let explained = RuleAnalyzer.explanation(for: enforced.first { $0.id == rule.id } ?? rule, in: comparison, appInstalled: appInstalled)
        analysisCache.explanations[rule.id] = explained
        return explained
    }

    private func enabledBlocklistIndex() -> BlocklistIndex {
        let scheduled = listSchedules
        var enabled = enforcedBlocklists.filter { $0.isEnabled && followsActiveProfile($0) && (!isTopToBottom || ($0.scope == .allApps && scheduled[$0.id] == nil)) }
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
        _ = (rules, groups, appGroups, codeHashRevision, settings.blocklistsFollowAliases)
        let now = Date()
        let stale = analysisCache.revision != analysisRevision || Due.isDue(analysisCache.computedAt, every: Self.analysisMaxAge, now: now)
        if stale { analysisCache = AnalysisCache(revision: analysisRevision, computedAt: now) }
    }

    public func profilesIncluding(group: RuleGroup) -> [Profile] { profiles.filter { $0.enabledGroupIDs.contains(group.id) } }

    public func profileSummary(for group: RuleGroup) -> String { describe(profilesIncluding(group: group)) }

    public func profileSummary(for list: Blocklist) -> String {
        describe(profiles.filter { $0.enabledBlocklistIDs.contains(list.id) })
    }

    private func describe(_ using: [Profile]) -> String {
        if using.count == profiles.count { return tr("All profiles") }
        if using.isEmpty { return tr("No profiles") }
        return using.map(\.name).joined(separator: ", ")
    }

    public func matchedRule(for c: Connection) -> MatchedRuleInfo {
        let verdict = c.verdict
        if let decided = rule(id: verdict.matchedRuleID) {
            let place = group(id: decided.groupID)?.title ?? tr("Rules")
            let meta = tr("\(place), \(decided.matchCount) matches, since \(Formatting.shortDate(decided.createdAt))")
            return MatchedRuleInfo(title: ruleSentence(decided), meta: meta, ruleID: decided.id, blocklistID: nil, action: decided.action)
        }
        if let listID = verdict.matchedBlocklistID, let list = blocklists.first(where: { $0.id == listID }) {
            let meta = list.isReportOnly ? tr("Blocklist “\(list.name)”, \(list.blockedToday) would have blocked today, report only")
                : tr("Blocklist “\(list.name)”, \(list.blockedToday) blocked today")
            return MatchedRuleInfo(title: Verdict.shownReason(verdict.reason), meta: meta,
                                   ruleID: nil, blocklistID: listID, action: .deny)
        }
        return MatchedRuleInfo(title: Verdict.shownReason(verdict.reason), meta: tr("No rule, \(mode.longTitle)"), ruleID: nil, blocklistID: nil, action: verdict.action)
    }


    public func applications(applySearch: Bool = false) -> [ApplicationSummary] {
        let totals = connectionTotals.byApplication()
        countRules(for: totals.map(\.app))
        var out = totals.map { t in
            ApplicationSummary(app: t.app, ruleCount: ruleCount(for: t.app), flowCount: t.flows, totalConnections: t.connections,
                               allowedCount: t.connections - t.denied, deniedCount: t.denied, bytesSent: t.bytesSent, bytesReceived: t.bytesReceived,
                               lastSeen: t.lastSeen, isLive: t.isLive, verdict: RuleBadge.Kind(denied: t.deniedFlows, of: t.flows))
        }
        if applySearch { out = searched(out) }
        return out.sorted { $0.lastSeen ?? .distantPast > $1.lastSeen ?? .distantPast }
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
        rules.filter { $0.condition.app == .group(group.id) }
    }

    public func appWideCondition(for app: AppIdentity, action: RuleAction) -> RuleCondition {
        let direction: DirectionMatcher = action == .deny ? .both : .outgoing
        return RuleCondition(app: .app(app.ref()), server: .any, port: .any, transport: .any, direction: direction, interface: .any)
    }

    public func appWideRule(for app: AppIdentity, action: RuleAction) -> Rule? {
        let wanted = appWideCondition(for: app, action: action)
        return rules.first { $0.condition == wanted && $0.lifetime == .forever && $0.action != .pass }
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
        followTraffic()
        let key = TrafficCache.Key(range: range, appID: appID)
        if let kept = trafficCache.reports[key] { return kept }
        let made = makeTrafficReport(range: range, appID: appID, now: Date())
        trafficCache.reports[key] = made
        return made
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
        followTraffic()
        return ledger.topApps(range, limit: 500).filter { appID == nil || $0.app.id == appID }
    }

    func applicationTraffic(between start: Date, and end: Date, limit: Int) -> [AppTraffic] {
        followTraffic()
        return ledger.topApps(between: start, and: end, limit: limit)
    }

    public func trafficApplications(range: TrafficRange) -> [AppIdentity] {
        followTraffic()
        if let kept = trafficCache.appChoices[range] { return kept }
        var seen = Set<String>()
        let choices = (ledger.topApps(range, limit: 500).map(\.app) + connections.map(\.app))
            .filter { seen.insert($0.id).inserted }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        trafficCache.appChoices[range] = choices
        return choices
    }

    private func followTraffic() {
        _ = (trafficRevision, connections)
        if trafficCache.version != dataVersion { trafficCache = TrafficCache(version: dataVersion) }
    }

    func makeTrafficReport(range: TrafficRange, appID: String?, now: Date) -> TrafficReport {
        let recorded = sums(range, appID: appID, now: now)
        let located = settings.showLocations
        let busiest = appID.map { id in ledger.topApps(range, limit: 50, now: now).filter { $0.app.id == id } } ?? ledger.topApps(range, now: now)
        return TrafficReport(range: range, appID: appID, samples: ledger.series(range, appID: appID, now: now),
                             totals: ledger.totals(range, appID: appID, now: now), topApps: busiest,
                             topDestinations: Array(Self.destinations(recorded, showLocations: located).prefix(7)),
                             countries: located ? Self.countries(recorded) : [])
    }

    public func recentlyDenied(limit: Int = 3) -> [Connection] {
        var found: [(connection: Connection, at: Date)] = []
        for c in connections {
            if found.count >= limit, let oldest = found.last, c.lastSeen <= oldest.at { break }
            guard let at = c.lastRefusal?.at else { continue }
            found.insert((c, at), at: found.firstIndex { $0.at < at } ?? found.endIndex)
            if found.count > limit { found.removeLast() }
        }
        return found.map(\.connection)
    }

    public func deniedCount(last interval: TimeInterval, now: Date = Date()) -> Int {
        let start = now.addingTimeInterval(-interval)
        return connectionsSince(start).count { $0.wasRefused(since: start) }
    }

    func connectionsRefused(since start: Date) -> [Connection] {
        let found = connectionsSince(start).filter { $0.wasRefused(since: start) }
        guard found.contains(where: { $0.refusals?.at != nil }) else { return found }
        return found.map { ($0, $0.refusals?.at ?? $0.lastSeen) }.sorted { $0.1 > $1.1 }.map(\.0)
    }


    public func checkBlocklists(_ query: String) -> BlocklistCheck {
        let wanted = query.trimmingCharacters(in: .whitespaces).lowercased()
        guard !wanted.isEmpty else { checkIndexes = [:]; return .empty }
        let address = IPAddress(wanted) == nil ? nil : wanted
        var indexes = checkIndexes
        defer { checkIndexes = indexes }
        func entry(of list: Blocklist) -> String? {
            let index = indexes[list.version] ?? BlocklistIndexCache.shared.index(for: [list])
            indexes[list.version] = index
            guard let hit = index.match(host: address == nil ? wanted : nil, ip: address) else { return nil }
            return list.entries.first { $0.value == hit.entry }?.value
        }
        let on = blocklists.filter(\.isEnabled), off = blocklists.filter { !$0.isEnabled }
        for list in on { if let found = entry(of: list) { return .blocked(listName: list.name, entry: found) } }
        if let list = off.first(where: { entry(of: $0) != nil }) { return .onDisabledList(listName: list.name) }
        return .clear
    }

    public func exceptions(for list: Blocklist) -> [Rule] { rules.filter { $0.exceptionForBlocklistID == list.id } }

    public var blocklistTotals: (lists: Int, activeEntries: Int, blockedToday: Int) {
        var entries = 0, blocked = 0
        for list in blocklists where list.isEnabled {
            entries += list.entryCount
            blocked += list.blockedToday
        }
        return (blocklists.count, entries, blocked)
    }
}

extension RandomAccessCollection {
    nonisolated func partitionPoint(where isPast: (Element) -> Bool) -> Index {
        var low = startIndex, high = endIndex
        while low != high {
            let middle = index(low, offsetBy: distance(from: low, to: high) / 2)
            if isPast(self[middle]) { high = middle } else { low = index(after: middle) }
        }
        return low
    }
}

extension RuleBadge.Kind {
    init(denied: Int, of total: Int) {
        self = denied == 0 ? .allowed : denied == total ? .denied : .mixed
    }
}
