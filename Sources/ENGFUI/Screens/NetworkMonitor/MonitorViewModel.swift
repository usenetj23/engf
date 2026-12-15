import SwiftUI
import Observation
import ENGFCore

@MainActor @Observable
final class MonitorViewModel {
    var sortOrder: [KeyPathComparator<MonitorRow>]
    var selectedGroupID: String?
    var fitRequest = 0
    static let defaultSortOrder = [KeyPathComparator(\MonitorRow.lastSeen, order: .reverse)]
    private(set) var holdsRowOrder = false
    @ObservationIgnored var holdReleaseDelay: Duration = .milliseconds(600)
    var appDecision: AppDecisionRequest?
    var pendingRemoval: [Connection]?
    var pendingHide: AppIdentity?

    private(set) var groups: [MonitorRow] = []
    private(set) var tableGroups: [MonitorRow] = []
    private(set) var rowsByID: [String: MonitorRow] = [:]
    private(set) var emptyReason: MonitorEmptyReason?
    private(set) var hasLoaded = false
    private(set) var now = Date()
    private var tick = 0

    @ObservationIgnored private var model: AppModel?
    @ObservationIgnored private var generation = 0
    @ObservationIgnored var rebuildInterval: Duration = .seconds(1)
    @ObservationIgnored var clockInterval: Duration = .seconds(10)
    private static let longList = 200
    private static let longListFactor = 4
    private static let largestSeededGroup = 50

    static func interval(_ base: Duration, shownRows: Int) -> Duration {
        shownRows > longList ? base * longListFactor : base
    }

    private var shownRows: Int {
        tableGroups.reduce(0) { $0 + 1 + (isExpanded($1.id) ? $1.servers.count : 0) }
    }
    @ObservationIgnored private var rebuiltAt: ContinuousClock.Instant?
    @ObservationIgnored private(set) var rebuildCount = 0
    @ObservationIgnored private var tickTask: Task<Void, Never>?
    @ObservationIgnored private var listeningTask: Task<Void, Never>?
    @ObservationIgnored private(set) var search = ConnectionQuery.parse("")
    @ObservationIgnored private var searchTask: Task<Void, Never>?
    @ObservationIgnored var searchDelay: Duration = .milliseconds(300)
    @ObservationIgnored var recentDelay: Duration = .seconds(2)
    @ObservationIgnored private var recentTask: Task<Void, Never>?
    @ObservationIgnored private var pendingReveal: String?
    @ObservationIgnored private var keptRow: String?
    @ObservationIgnored private var shownGrouping = ConnectionGrouping.apps
    @ObservationIgnored private var hoveredRegions: Set<HoverRegion> = []
    @ObservationIgnored private var holdRelease: Task<Void, Never>?
    @ObservationIgnored private var shownOrder = ShownOrder()
    @ObservationIgnored private var baseDomains: [String: String] = [:]
    @ObservationIgnored private var owners: [String: String] = [:]
    @ObservationIgnored private var ownersLoaded = false
    @ObservationIgnored private var tracker = MonitorSnapshotTracker()
    @ObservationIgnored private var rowCache = MonitorRowCache()
    @ObservationIgnored var diffsSnapshots = true
    @ObservationIgnored private var expiryTask: Task<Void, Never>?
    @ObservationIgnored private(set) var lastReusedRows = 0
    @ObservationIgnored private(set) var lastBuiltRows = 0

    init() {
        sortOrder = Self.defaultSortOrder
    }

    var firstColumnTitle: String {
        switch model?.monitorGrouping ?? .apps {
        case .apps: "Application / Server"
        case .domains: "Domain / Server"
        case .countries: "Country / Server"
        case .direction: "Direction / Server"
        case .network: "Network / Server"
        case .helper: "Helper / Server"
        case .flat: "Server"
        }
    }


    func start(model: AppModel) {
        stop()
        self.model = model
        search = ConnectionQuery.parse(model.searchText)
        generation += 1
        track()
        listeningTask = Task { [weak model] in
            while !Task.isCancelled, let model {
                if !model.settings.monitorHidesListening || model.monitorFilter.state == .listen { await model.refreshListening() }
                try? await Task.sleep(for: .seconds(3))
            }
        }
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let interval = self?.clockInterval else { return }
                try? await Task.sleep(for: interval)
                guard !Task.isCancelled, let self else { return }
                self.tick &+= 1
            }
        }
    }

    func stop() {
        generation += 1
        tickTask?.cancel(); tickTask = nil
        expiryTask?.cancel(); expiryTask = nil
        searchTask?.cancel(); searchTask = nil
        recentTask?.cancel(); recentTask = nil
        listeningTask?.cancel(); listeningTask = nil
        model = nil
        holdRelease?.cancel(); holdRelease = nil
        hoveredRegions.removeAll()
        holdsRowOrder = false
    }

    enum HoverRegion { case list, inspector }

    func pointer(_ inside: Bool, over region: HoverRegion) {
        if inside { hoveredRegions.insert(region) } else { hoveredRegions.remove(region) }
        holdRelease?.cancel(); holdRelease = nil
        if !hoveredRegions.isEmpty {
            if !holdsRowOrder { holdsRowOrder = true }
        } else if holdsRowOrder {
            let delay = holdReleaseDelay
            holdRelease = Task { [weak self] in
                try? await Task.sleep(for: delay)
                guard !Task.isCancelled, let self, self.hoveredRegions.isEmpty else { return }
                self.holdsRowOrder = false
            }
        }
    }

    func searchChanged(_ text: String) {
        searchTask?.cancel(); searchTask = nil
        let query = ConnectionQuery.parse(text)
        guard query.key != search.key else { return }
        guard searchDelay > .zero else {
            apply(query)
            return
        }
        let delay = searchDelay
        searchTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self else { return }
            self.apply(query)
        }
    }

    private func apply(_ query: ConnectionQuery) {
        search = query
        refresh()
        recentTask?.cancel(); recentTask = nil
        guard !query.isEmpty else { return }
        let delay = recentDelay
        recentTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, self.search.key == query.key else { return }
            self.model?.recordRecentSearch(query.text)
        }
    }

    func refresh() {
        generation += 1
        track()
    }

    private func track() {
        guard let model else { return }
        let gen = generation
        let pass = withObservationTracking {
            rebuild(model)
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, self.generation == gen else { return }
                if let last = self.rebuiltAt {
                    try? await Task.sleep(until: last + Self.interval(self.rebuildInterval, shownRows: self.shownRows), clock: .continuous)
                    guard self.generation == gen else { return }
                }
                self.track()
            }
        }
        rebuiltAt = .now
        finish(pass)
    }

    private func finish(_ pass: RebuildPass) {
        guard let model else { return }
        if model.settings.resolveHostNames { model.resolveMissingHosts(window: connectionRows.compactMap(\.connection)) }
        if !model.monitorExpansionSeeded, let first = groups.first, first.isGroup {
            if first.servers.count <= Self.largestSeededGroup { model.monitorExpanded.insert(first.id) }
            model.monitorExpansionSeeded = true
        }
        if pass.term != model.monitorExpansionSearch {
            model.monitorExpansionSearch = pass.term
            model.monitorExpanded.subtract(model.monitorOpenedBySearch)
            model.monitorOpenedBySearch = []
            let found = groups.reduce(0) { $0 + $1.servers.count }
            if !pass.term.isEmpty, found <= Self.longList {
                model.monitorOpenedBySearch = Set(groups.filter { $0.isGroup && !model.monitorExpanded.contains($0.id) }.map(\.id))
                model.monitorExpanded.formUnion(model.monitorOpenedBySearch)
            }
        }
        applyPendingReveal()
        scheduleExpiry()
    }

    private func scheduleExpiry() {
        expiryTask?.cancel(); expiryTask = nil
        guard let at = nextExpiry else { return }
        let gen = generation
        expiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(0.1, at.timeIntervalSinceNow) + 0.05))
            guard !Task.isCancelled, let self, self.generation == gen else { return }
            self.refresh()
        }
    }
    @ObservationIgnored private var nextExpiry: Date?


    func isExpanded(_ id: String) -> Bool { model?.monitorExpanded.contains(id) ?? false }

    func setExpanded(_ id: String, _ value: Bool) {
        if value { model?.monitorExpanded.insert(id) } else { model?.monitorExpanded.remove(id) }
        model?.monitorOpenedBySearch.remove(id)
    }

    var hasGroups: Bool { groups.contains(where: \.isGroup) }
    var offersCollapseAll: Bool { Self.offersCollapseAll(tableGroups, open: model?.monitorExpanded ?? []) }

    static func offersCollapseAll(_ groups: [MonitorRow], open: Set<String>) -> Bool {
        let shown = groups.filter(\.isGroup)
        guard shown.contains(where: { open.contains($0.id) }) else { return false }
        return groupsToOpen(shown, alreadyOpen: open).isEmpty
    }

    func setAllExpanded(_ value: Bool) {
        model?.monitorOpenedBySearch = []
        guard value else { model?.monitorExpanded.subtract(groups.map(\.id)); return }
        model?.monitorExpanded.formUnion(Self.groupsToOpen(tableGroups, alreadyOpen: model?.monitorExpanded ?? []))
    }

    static func groupsToOpen(_ groups: [MonitorRow], alreadyOpen: Set<String>) -> [String] {
        var rows = groups.filter { $0.isGroup && alreadyOpen.contains($0.id) }.reduce(0) { $0 + $1.servers.count }
        var open: [String] = []
        for g in groups where g.isGroup && !alreadyOpen.contains(g.id) {
            guard rows + g.servers.count <= openRowBudget else { break }
            rows += g.servers.count
            open.append(g.id)
        }
        return open
    }

    static let shownServersPerGroup = 200
    static let shownFlatRows = 1000
    static let openRowBudget = 1000

    static func capped(_ rows: [MonitorRow], grouping: ConnectionGrouping, keeping kept: String? = nil) -> [MonitorRow] {
        if grouping == .flat {
            guard rows.count > shownFlatRows else { return rows }
            let cut = Array(rows.prefix(shownFlatRows))
            guard let kept, !cut.contains(where: { $0.id == kept }), let row = rows.first(where: { $0.id == kept }) else { return cut }
            return cut + [row]
        }
        return rows.map { row in
            guard row.servers.count > shownServersPerGroup else { return row }
            var cut = row
            cut.servers = Array(row.servers.prefix(shownServersPerGroup))
            if let kept, !cut.servers.contains(where: { $0.id == kept }), let server = row.servers.first(where: { $0.id == kept }) {
                cut.servers.append(server)
            }
            return cut
        }
    }

    var connectionRows: [MonitorRow] { groups.flatMap { $0.isGroup ? $0.servers : [$0] } }

    func reveal(_ connectionID: String?) {
        pendingReveal = connectionID
        keptRow = connectionID
        if let connectionID, rowsByID[connectionID] != nil,
           !tableGroups.contains(where: { $0.id == connectionID || $0.servers.contains { $0.id == connectionID } }) {
            tableGroups = Self.capped(groups, grouping: shownGrouping, keeping: connectionID)
        }
        applyPendingReveal()
    }

    private func applyPendingReveal() {
        guard let id = pendingReveal else { return }
        if let g = groups.first(where: { group in group.servers.contains { $0.id == id } }) {
            model?.monitorExpanded.insert(g.id)
            pendingReveal = nil
        }
    }


    private struct RebuildPass { var term: String }

    static func listeningSocket(_ socket: ListeningSocket, matches query: ConnectionQuery) -> Bool {
        query.isEmpty || query.alternatives.contains { $0.allSatisfy { term in
            let matched: Bool
            switch term.field {
            case nil: matched = [socket.app.name, "\(socket.address):\(socket.port)", "listen"].contains { $0.localizedCaseInsensitiveContains(term.value) }
            case .app: matched = socket.app.name.localizedCaseInsensitiveContains(term.value)
            case .port: matched = String(socket.port) == term.value
            default: matched = false
            }
            return term.isNegated ? !matched : matched
        } }
    }

    private func rebuild(_ model: AppModel) -> RebuildPass {
        _ = tick
        rebuildCount += 1
        let now = Date()
        let range = model.monitorRange
        let filters = model.monitorFilter
        var grouping = model.settings.showLocations || model.monitorGrouping != .countries ? model.monitorGrouping : .apps
        if filters.state == .listen && grouping != .flat { grouping = .apps }
        let sortOrder = self.sortOrder
        let query = search
        let term = query.key
        let hold = holdsRowOrder
        let span = model.monitorSpan
        let inRange = model.monitorConnections(now: now)
        let focus = model.monitorFocusApp
        let section = model.monitorFocusSeparator.flatMap { id in model.ruleSeparators.first { $0.id == id } }
        let ruleFocus = model.monitorFocusRule
        let focused: ArraySlice<Connection>
        if let focus { focused = inRange.filter { Self.matchesFocus(focus, $0.app) }[...] }
        else if let section { focused = inRange.filter { model.isDecided($0, bySeparator: section.id) }[...] }
        else if let ruleFocus { focused = inRange.filter { $0.verdict.matchedRuleID == ruleFocus || $0.verdict.matchedBlocklistID == ruleFocus }[...] }
        else { focused = inRange }
        let searched = query.isEmpty ? focused : focused.filter(model.searchMatcher(query))[...]
        let undecided = model.undecidedIDs(among: searched)
        var visible = filters.isActive ? searched.filter(filters.accepts)[...] : searched
        if filters.decision == .undecided { visible = visible.filter { undecided.contains($0.id) }[...] }
        if model.settings.monitorHidesLoopback { visible = visible.filter { !ListeningSocket.isLoopback($0.endpoint.ip) }[...] }

        let chosen = filters.showsListeningOnly
        let showsListening = (chosen || !model.settings.monitorHidesListening && span == nil && !filters.isActive) && section == nil
            && ruleFocus == nil && (grouping == .apps || grouping == .flat)
        let scope = model.viewScope
        let listening = showsListening && scope.country == nil && scope.period == nil ? model.listeningSockets.filter { socket in
            if !scope.matches(appID: socket.app.id) { return false }
            if model.settings.monitorHidesLoopback && socket.isLoopback { return false }
            if let focus, !Self.matchesFocus(focus, socket.app) { return false }
            return Self.listeningSocket(socket, matches: query)
        } : []

        let reason: MonitorEmptyReason?
        if !listening.isEmpty { reason = nil }
        else if model.connections.isEmpty { reason = .noConnections }
        else if inRange.isEmpty { reason = scope.isActive ? .viewScope(scope.summary) : .outOfRange(range) }
        else if focused.isEmpty, let focus { reason = .focusedOnApp(focus) }
        else if focused.isEmpty, let section { reason = .focusedOnSeparator(section.name) }
        else if focused.isEmpty, let ruleFocus { reason = .focusedOnRule(model.focusTitle(rule: ruleFocus) ?? "This Rule") }
        else if searched.isEmpty { reason = .noSearchResults(term) }
        else if visible.isEmpty { reason = .filtered }
        else { reason = nil }

        if baseDomains.count > 50_000 { baseDomains.removeAll(keepingCapacity: true) }
        if owners.count > 50_000 || ownersLoaded != model.ownerDatabase.isLoaded { owners.removeAll(keepingCapacity: true) }
        ownersLoaded = model.ownerDatabase.isLoaded
        let reputationAnswers = model.reputationAnswers
        let facts: (String) -> (owner: String, reputation: ThreatIntelVerdict.Status?) = { [self] ip in
            let owner = owners[ip] ?? model.ownerDatabase.owner(ip: ip)?.organization ?? ""
            owners[ip] = owner
            guard let byProvider = reputationAnswers[ip], !byProvider.isEmpty else { return (owner, nil) }
            let answers = byProvider.values.map(\.status)
            return (owner, [.malicious, .suspicious, .clean].first(where: answers.contains))
        }
        let basis = ShownOrder.Basis(grouping: grouping, range: range, span: span, filters: filters, term: term, sortOrder: sortOrder, scope: scope)
        if shownOrder.basis != basis { tracker.reset(); rowCache.reset() }
        let marks = diffsSnapshots ? tracker.advance(to: Array(visible), now: now)
            : MonitorSnapshotTracker.Result(diff: SnapshotDiff(), gone: [], newIDs: [], nextExpiry: nil)
        nextExpiry = marks.nextExpiry
        let listed = marks.gone.isEmpty ? visible : (Array(visible) + marks.gone)[...]
        rowCache.beginPass()
        var built = Self.makeGroups(from: listed, grouping: grouping, sortOrder: sortOrder, resolvedHosts: model.resolvedHosts,
                                    rates: model.flowRates, history: model.flowHistory, undecided: undecided, facts: facts, baseDomains: &baseDomains,
                                    cache: &rowCache, gone: Set(marks.gone.map(\.id)), new: marks.newIDs, touched: diffsSnapshots ? marks.diff.changed.union(marks.diff.new) : nil)
        rowCache.finishPass()
        lastReusedRows = rowCache.reused; lastBuiltRows = rowCache.built
        built = Self.adding(listening, to: built, grouping: grouping, sortOrder: sortOrder)
        if hold, shownOrder.basis == basis { built = shownOrder.applied(to: built) }
        shownOrder = ShownOrder(basis: basis, rows: built)
        var rows: [String: MonitorRow] = [:]
        for g in built { rows[g.id] = g; for s in g.servers { rows[s.id] = s } }

        self.now = now
        self.groups = built
        self.shownGrouping = grouping
        self.tableGroups = Self.capped(built, grouping: grouping, keeping: keptRow)
        self.rowsByID = rows
        self.emptyReason = reason
        self.hasLoaded = true
        return RebuildPass(term: term)
    }

    private static func adding(_ sockets: [ListeningSocket], to rows: [MonitorRow], grouping: ConnectionGrouping,
                               sortOrder: [KeyPathComparator<MonitorRow>]) -> [MonitorRow] {
        guard !sockets.isEmpty else { return rows }
        if grouping == .flat {
            return MonitorRowOrder.sorted(rows + sockets.map { listeningRow($0, grouping: grouping) }, using: sortOrder)
        }
        var byID = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for (appID, own) in Dictionary(grouping: sockets, by: \.app.id) {
            let id = "\(grouping.rawValue):\(appID)"
            var group = byID[id] ?? MonitorRow(
                id: id, kind: .group, grouping: grouping, title: own[0].app.name, subtitle: nil, app: own[0].app, countryCode: nil,
                verdict: .allowed, location: "", port: 0, portText: "", sent: 0, received: 0, lastSeen: .distantPast,
                isLive: false, isIncoming: false, childCount: 0, connection: nil)
            group.servers = MonitorRowOrder.sorted(group.servers + own.map { listeningRow($0, grouping: grouping) }, using: sortOrder)
            group.childCount = group.servers.count
            byID[id] = group
        }
        return MonitorRowOrder.sorted(Array(byID.values), using: sortOrder)
    }

    private static func listeningRow(_ socket: ListeningSocket, grouping: ConnectionGrouping) -> MonitorRow {
        var row = MonitorRow(
            id: socket.id, kind: .server, grouping: grouping,
            title: "\(socket.address.contains(":") ? "[\(socket.address)]" : socket.address):\(socket.port)",
            subtitle: grouping == .apps ? nil : socket.app.name, app: socket.app, countryCode: nil, verdict: .allowed,
            location: socket.address == "*" ? "All interfaces" : (socket.isLoopback ? "This Mac only" : "One interface"),
            port: Int(socket.port), portText: PortServices.display(socket.port, transport: "TCP"), sent: 0, received: 0,
            lastSeen: .distantPast, isLive: false, isIncoming: true, childCount: 0, connection: nil)
        row.listening = socket
        return row
    }

    static func matchesFocus(_ ref: AppRef, _ app: AppIdentity) -> Bool {
        ref.isSameApp(as: app.ref()) || ref.coversVersion(of: app.ref())
    }

    private static func makeGroups(from list: ArraySlice<Connection>, grouping: ConnectionGrouping, sortOrder: [KeyPathComparator<MonitorRow>],
                                   resolvedHosts: [String: String], rates: [String: RuleRate], history: [String: [RuleRate]], undecided: Set<String>,
                                   facts: (String) -> (owner: String, reputation: ThreatIntelVerdict.Status?),
                                   baseDomains: inout [String: String], cache: inout MonitorRowCache,
                                   gone: Set<String>, new: Set<String>, touched: Set<String>?) -> [MonitorRow] {
        func key(_ c: Connection) -> String {
            switch grouping {
            case .apps: return c.app.id
            case .domains:
                let host = displayName(c, resolvedHosts: resolvedHosts)
                if let known = baseDomains[host] { return known }
                let base = DomainName.baseDomain(of: host)
                baseDomains[host] = base
                return base
            case .countries: return c.endpoint.geo?.countryCode ?? "??"
            case .direction: return c.direction.rawValue
            case .network: return ConnectionGrouping.networkKey(c.endpoint.ip)
            case .helper: return ConnectionGrouping.helperKey(c.app)
            case .flat: return c.id
            }
        }
        func rows(_ cs: [Connection]) -> [MonitorRow] {
            MonitorRowOrder.sorted(cs.map { c in
                let (owner, reputation) = facts(c.endpoint.ip)
                let stamp = MonitorRowCache.Stamp(
                    grouping: grouping, title: displayName(c, resolvedHosts: resolvedHosts),
                    isUndecided: undecided.contains(c.id), owner: owner, reputation: reputation,
                    rate: rates[c.id] ?? RuleRate(up: 0, down: 0), history: history[c.id] ?? [], isGone: gone.contains(c.id), isNew: new.contains(c.id))
                return cache.row(id: c.id, stamp: stamp, connectionUnchanged: touched.map { !$0.contains(c.id) } ?? false) {
                    var row = serverRow(c, grouping: grouping, resolvedHosts: resolvedHosts)
                    row.isUndecided = stamp.isUndecided
                    (row.owner, row.reputation) = (owner, reputation)
                    row.rate = rates[c.id] ?? row.rate
                    row.history = stamp.history
                    row.isGone = stamp.isGone; row.isNew = stamp.isNew
                    return row
                }
            }, using: sortOrder)
        }
        if grouping == .flat { return rows(Array(list)) }

        var buckets: [String: [Connection]] = [:]
        for c in list { buckets[key(c), default: []].append(c) }

        let groups = buckets.map { k, cs -> MonitorRow in
            let first = cs[0]
            let title: String
            switch grouping {
            case .apps: title = first.app.name
            case .domains: title = k
            case .countries: title = first.endpoint.geo?.country ?? "Unknown Location"
            case .direction: title = first.direction.title
            case .network: title = ConnectionGrouping.networkTitle(k)
            case .helper: title = ConnectionGrouping.helperTitle(first.app)
            case .flat: title = first.app.name
            }
            let location = GroupLocation.text(for: cs, groupedByCountry: grouping == .countries)
            let denied = cs.filter(\.isDenied).count
            let servers = rows(cs)
            var group = MonitorRow(
                id: "\(grouping.rawValue):\(k)", kind: .group, grouping: grouping, title: title, subtitle: nil,
                app: grouping == .apps ? first.app : nil, countryCode: grouping == .countries ? k : nil,
                verdict: denied == 0 ? (cs.contains { $0.verdict.wouldHave == .deny } ? .wouldDeny : .allowed) : (denied == cs.count ? .denied : .mixed), location: location,
                port: 0, portText: "", sent: cs.reduce(0) { $0 + $1.bytesSent }, received: cs.reduce(0) { $0 + $1.bytesReceived },
                lastSeen: cs.map(\.lastSeen).max() ?? .distantPast, isLive: cs.contains { $0.isLive }, isIncoming: false,
                childCount: cs.count, servers: servers, connection: nil, undecidedCount: servers.filter(\.isUndecided).count,
                countryCodes: Self.flagCodes(of: cs))
            group.rate = MonitorRow.sum(servers.map(\.rate))
            group.history = FlowHistory.sum(servers.map(\.history))
            return group
        }
        return MonitorRowOrder.sorted(groups, using: sortOrder)
    }

    private static func displayName(_ c: Connection, resolvedHosts: [String: String]) -> String {
        if let host = c.endpoint.host { return host }
        if let name = resolvedHosts[c.endpoint.ip], !name.isEmpty { return name }
        return c.endpoint.ip
    }

    private static func serverRow(_ c: Connection, grouping: ConnectionGrouping, resolvedHosts: [String: String]) -> MonitorRow {
        let geo = c.endpoint.geo
        var row = MonitorRow(
            id: c.id, kind: .server, grouping: grouping, title: displayName(c, resolvedHosts: resolvedHosts),
            subtitle: grouping == .apps ? nil : c.app.name, app: c.app, countryCode: geo?.countryCode,
            verdict: c.isDenied ? .denied : (c.verdict.wouldHave == .deny ? .wouldDeny : .allowed),
            location: geo.map { $0.isLocal ? "Local network" : $0.shortName } ?? "Unknown",
            port: Int(c.servicePort), portText: PortServices.display(c.servicePort, transport: c.endpoint.transport.title), sent: c.bytesSent, received: c.bytesReceived,
            lastSeen: c.lastSeen, isLive: c.isLive, isIncoming: c.direction == .incoming, childCount: 0, connection: c)
        if let geo, !geo.isLocal, geo.countryCode != "??" { row.countryCodes = [geo.countryCode] }
        return row
    }

    private static func flagCodes(of connections: [Connection]) -> [String] {
        var counts: [String: Int] = [:]
        for c in connections {
            guard let geo = c.endpoint.geo, !geo.isLocal, geo.countryCode != "??" else { continue }
            counts[geo.countryCode, default: 0] += 1
        }
        return counts.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(3).map(\.key)
    }
}

nonisolated enum MonitorRowOrder {
    private typealias Step = (Int, Int) -> ComparisonResult

    static func sorted(_ rows: [MonitorRow], using sortOrder: [KeyPathComparator<MonitorRow>]) -> [MonitorRow] {
        guard rows.count > 1 else { return rows }
        let steps = sortOrder.compactMap { step($0, rows) }
        guard steps.count == sortOrder.count else { return rows.sorted(using: sortOrder + [KeyPathComparator(\MonitorRow.id)]) }
        let ids = rows.map(\.id)
        let order = rows.indices.sorted { i, j in
            for step in steps {
                let result = step(i, j)
                if result != .orderedSame { return result == .orderedAscending }
            }
            return ids[i] < ids[j]
        }
        return order.map { rows[$0] }
    }

    private static func step(_ comparator: KeyPathComparator<MonitorRow>, _ rows: [MonitorRow]) -> Step? {
        let forward = comparator.order == .forward
        func by<Value: Comparable>(_ value: (MonitorRow) -> Value) -> Step {
            let values = rows.map(value)
            return { i, j in
                let x = values[i], y = values[j]
                if x == y { return .orderedSame }
                return (x < y) == forward ? .orderedAscending : .orderedDescending
            }
        }
        func text(_ value: (MonitorRow) -> String) -> Step {
            let values = rows.map(value)
            return { i, j in
                let result = values[i].localizedStandardCompare(values[j])
                if forward || result == .orderedSame { return result }
                return result == .orderedAscending ? .orderedDescending : .orderedAscending
            }
        }
        let keyPath = comparator.keyPath
        if keyPath == \MonitorRow.lastSeen { return by { $0.lastSeen } }
        if keyPath == \MonitorRow.sent { return by { $0.sent } }
        if keyPath == \MonitorRow.received { return by { $0.received } }
        if keyPath == \MonitorRow.port { return by { $0.port } }
        if keyPath == \MonitorRow.ruleRank { return by { $0.ruleRank } }
        if keyPath == \MonitorRow.title { return text { $0.title } }
        if keyPath == \MonitorRow.location { return text { $0.location } }
        if keyPath == \MonitorRow.connections { return by { $0.connections } }
        if keyPath == \MonitorRow.total { return by { $0.total } }
        if keyPath == \MonitorRow.firstSeen { return by { $0.firstSeen } }
        if keyPath == \MonitorRow.localPort { return by { $0.localPort } }
        if keyPath == \MonitorRow.pid { return by { $0.pid } }
        if keyPath == \MonitorRow.totalRate { return by { $0.totalRate } }
        if keyPath == \MonitorRow.ruleIDText { return text { $0.ruleIDText } }
        if keyPath == \MonitorRow.reputationRank { return by { $0.reputationRank } }
        if keyPath == \MonitorRow.application { return text { $0.application } }
        if keyPath == \MonitorRow.address { return text { $0.address } }
        if keyPath == \MonitorRow.protocolName { return text { $0.protocolName } }
        if keyPath == \MonitorRow.applicationProtocol { return text { $0.applicationProtocol } }
        if keyPath == \MonitorRow.directionName { return text { $0.directionName } }
        if keyPath == \MonitorRow.interfaceName { return text { $0.interfaceName } }
        if keyPath == \MonitorRow.stateName { return text { $0.stateName } }
        if keyPath == \MonitorRow.decidedBy { return text { $0.decidedBy } }
        if keyPath == \MonitorRow.owner { return text { $0.owner } }
        if keyPath == \MonitorRow.userName { return text { $0.userName } }
        if keyPath == \MonitorRow.bundleID { return text { $0.bundleID } }
        if keyPath == \MonitorRow.signature { return text { $0.signature } }
        if keyPath == \MonitorRow.path { return text { $0.path } }
        return nil
    }
}

private struct ShownOrder {
    struct Basis: Equatable {
        var grouping: ConnectionGrouping
        var range: TrafficRange
        var span: DateInterval?
        var filters: MonitorFilter
        var term: String
        var sortOrder: [KeyPathComparator<MonitorRow>]
        var scope: ViewScope
    }

    var basis: Basis?
    private var rows: [MonitorRow] = []

    init() {}

    init(basis: Basis, rows: [MonitorRow]) {
        self.basis = basis
        self.rows = rows
    }

    func applied(to sorted: [MonitorRow]) -> [MonitorRow] {
        let shown = Dictionary(rows.map { ($0.id, $0.servers) }, uniquingKeysWith: { first, _ in first })
        return Self.held(sorted, positions: Self.positions(of: rows)).map { g in
            guard let servers = shown[g.id] else { return g }
            var g = g
            g.servers = Self.held(g.servers, positions: Self.positions(of: servers))
            return g
        }
    }

    private static func positions(of rows: [MonitorRow]) -> [String: Int] {
        var positions: [String: Int] = [:]
        positions.reserveCapacity(rows.count)
        for (i, row) in rows.enumerated() { positions[row.id] = i }
        return positions
    }

    private static func held(_ rows: [MonitorRow], positions: [String: Int]) -> [MonitorRow] {
        var known: [(position: Int, index: Int)] = []
        var added: [Int] = []
        for i in rows.indices {
            if let position = positions[rows[i].id] { known.append((position, i)) } else { added.append(i) }
        }
        known.sort { $0.position < $1.position }
        return known.map { rows[$0.index] } + added.map { rows[$0] }
    }
}
