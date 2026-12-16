import Foundation
import ENGFCore

extension AppModel {

    public func connectionsInRange(_ range: TrafficRange, applySearch: Bool = false, now: Date = Date()) -> [Connection] {
        let base = connectionsSince(now.addingTimeInterval(-range.duration))
        return applySearch ? base.filter(searchMatcher()) : Array(base)
    }

    public func connectionsSince(_ date: Date) -> ArraySlice<Connection> {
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

    public func monitorSearchCompletions() -> [ConnectionQuery.Completion] {
        ConnectionQuery.completions(for: searchText, candidates: { self.monitorSearchValues($0) })
    }

    func acceptFirstMonitorSearchCompletion() -> Bool {
        guard let first = monitorSearchCompletions().first, first.text != searchText else { return false }
        searchText = first.text
        return true
    }

    private func monitorSearchValues(_ field: ConnectionQuery.Field) -> [ConnectionQuery.Candidate] {
        let now = Date()
        if let cached = searchValueCache, cached.field == field, now.timeIntervalSince(cached.at) < Self.searchValueLifetime {
            return cached.values
        }
        let values = ConnectionQuery.candidates(searchValues(field, in: monitorConnections(now: now)))
        searchValueCache = (field, now, values)
        return values
    }

    private func searchValues(_ field: ConnectionQuery.Field, in connections: ArraySlice<Connection>) -> [String] {
        switch field {
        case .verdict: return ["allow", "deny"]
        case .dir: return ["in", "out"]
        case .proto: return TransportProtocol.allCases.map(\.rawValue)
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
            case .network: ConnectionGrouping.networkKey(c.endpoint.ip)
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

    func monitorConnections(now: Date = Date()) -> ArraySlice<Connection> {
        let base: ArraySlice<Connection>
        if let span = monitorSpan {
            base = connectionsSince(span.start).filter { TimeSpan.touches(span, first: $0.firstSeen, last: $0.lastSeen) }[...]
        } else {
            base = connectionsSince(now.addingTimeInterval(-monitorRange.duration))
        }
        return viewScope.isActive ? viewScope.filter(base, now: now)[...] : base
    }

    public var monitorSummary: String {
        let list = monitorConnections()
        let apps = Set(list.map(\.app.id)).count
        let undecided = undecidedIDs(among: list).count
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
        let text = RuleAnalyzer.explanation(for: enforced.first { $0.id == rule.id } ?? rule, in: enforced, groups: groups, appGroups: appGroups,
                                            profiles: profiles, blocked: enabledBlocklistIndex(), appInstalled: appInstalled, order: evaluationOrder)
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
        var byApp: [String: [Connection]] = [:]
        for c in connections { byApp[c.app.id, default: []].append(c) }
        var out: [ApplicationSummary] = byApp.map { _, cs in
            let app = cs[0].app
            let denied = cs.filter(\.isDenied)
            let deniedCount = denied.reduce(0) { $0 + $1.connectionCount }
            let total = cs.reduce(0) { $0 + $1.connectionCount }
            return ApplicationSummary(app: app, ruleCount: ruleCount(for: app), flowCount: cs.count, totalConnections: total,
                                      allowedCount: total - deniedCount, deniedCount: deniedCount,
                                      bytesSent: cs.reduce(0) { $0 + $1.bytesSent }, bytesReceived: cs.reduce(0) { $0 + $1.bytesReceived },
                                      lastSeen: cs.map(\.lastSeen).max(), isLive: cs.contains { $0.isLive }, verdict: aggregate(cs))
        }
        if applySearch { out = searched(out) }
        return out.sorted { ($0.lastSeen ?? .distantPast) > ($1.lastSeen ?? .distantPast) }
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
        let revision = analysisRevision
        if ruleCounts.revision != revision { ruleCounts = (revision, [:]) }
        if let count = ruleCounts.byApp[app] { return count }
        let count = rules(for: app).count
        ruleCounts.byApp[app] = count
        return count
    }

    public func rules(for app: AppIdentity) -> [Rule] {
        rules.filter { rule in
            switch rule.condition.app {
            case .any: false
            case .app(let ref): ref.matches(app)
            case .group(let id): appGroups.first { $0.id == id }?.contains(app) ?? false
            case .tag(let tag): appGroups.contains { $0.tags.contains(tag) && $0.contains(app) }
            case .appleServices: AppleServices.contains(app)
            case .developer(let developer): developer.matches(app)
            }
        }
    }

    public func rulesAffecting(_ app: AppIdentity) -> [Rule] {
        let inProfile = activeProfile?.enabledGroupIDs
        let live = Set(groups.filter { $0.isEnabled && inProfile?.contains($0.id) != false }.map(\.id))
        let own = Set(rules(for: app).map(\.id))
        let affecting = rules.filter { rule in
            guard live.contains(rule.groupID), rule.action != .pass else { return false }
            if case .any = rule.condition.app { return true }
            if own.contains(rule.id) { return true }
            guard rule.coversHelpers == true, case .app(let ref) = rule.condition.app else { return false }
            return ref.contains(toolIn: app)
        }
        let order = evaluationOrder ?? RuleEngine.precedenceOrder(rules: affecting, blocklists: [])
        let position = Dictionary(order.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        return affecting.sorted { position[$0.id] ?? .max < position[$1.id] ?? .max }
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
        var acc: [String: CountryStat] = [:]
        for c in connectionsInRange(range, now: now) where appID == nil || c.app.id == appID {
            guard let g = c.endpoint.geo, !g.isLocal else { continue }
            var s = acc[g.countryCode] ?? CountryStat(countryCode: g.countryCode, country: g.country, connections: 0, denied: 0, bytes: 0)
            s.connections += c.connectionCount
            if c.isDenied { s.denied += c.connectionCount }
            s.bytes += c.bytesSent + c.bytesReceived
            acc[g.countryCode] = s
        }
        return acc.values.sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.countryCode < $1.countryCode }
    }

    public func mapPins(range: TrafficRange = .h24, appID: String? = nil, now: Date = Date()) -> [MapPin] {
        var acc: [String: MapPin] = [:]
        for c in connectionsInRange(range, now: now) where appID == nil || c.app.id == appID {
            guard let g = c.endpoint.geo, g.hasCoordinates else { continue }
            var p = acc[g.id] ?? MapPin(id: g.id, city: g.city, region: g.region, country: g.country, countryCode: g.countryCode, latitude: g.latitude, longitude: g.longitude, connections: 0, denied: 0)
            p.connections += c.connectionCount
            if c.isDenied { p.denied += c.connectionCount }
            acc[g.id] = p
        }
        return acc.values.sorted { $0.connections > $1.connections }
    }

    public func connections(inCountry code: String, range: TrafficRange = .h24, appID: String? = nil) -> [Connection] {
        connectionsInRange(range).filter { $0.endpoint.geo?.countryCode == code && (appID == nil || $0.app.id == appID) }
            .sorted { $0.connectionCount > $1.connectionCount }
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
        let since = now.addingTimeInterval(-range.duration)
        let showLocations = settings.showLocations
        var dests: [String: DestinationStat] = [:]
        for c in connectionsSince(since) where appID == nil || c.app.id == appID {
            let host = c.endpoint.displayHost
            var d = dests[host] ?? DestinationStat(host: host, countryCode: showLocations ? (c.endpoint.geo?.countryCode ?? "??") : "??", connections: 0, denied: false)
            d.connections += c.connectionCount
            d.denied = d.denied || c.isDenied
            dests[host] = d
        }
        let top = appID == nil ? ledger.topApps(range, now: now) : ledger.topApps(range, limit: 50, now: now).filter { $0.app.id == appID }
        return TrafficReport(range: range, appID: appID, samples: ledger.series(range, appID: appID, now: now),
                             totals: ledger.totals(range, appID: appID, now: now), topApps: top,
                             topDestinations: dests.values.sorted { $0.connections > $1.connections }.prefix(7).map { $0 },
                             countries: showLocations ? countryStats(range: range, appID: appID, now: now) : [])
    }

    public func recentlyDenied(limit: Int = 3) -> [Connection] {
        Array(connections.lazy.filter(\.isDenied).prefix(limit))
    }

    public func deniedCount(last interval: TimeInterval, now: Date = Date()) -> Int {
        connections.reduce(0) { total, connection in
            connection.isDenied && now.timeIntervalSince(connection.lastSeen) <= interval ? total + 1 : total
        }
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
