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
    var rowsByID: RowIndex { RowIndex(groups: groups, cache: rowCache) }
    private(set) var emptyReason: MonitorEmptyReason?
    private(set) var chart = MonitorChart()
    @ObservationIgnored private var chartBuilder = MonitorChartBuilder()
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
    @ObservationIgnored private var resolvedHosts: [String: String] = [:]
    @ObservationIgnored private var reputations: [String: ThreatIntelVerdict.Status] = [:]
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
                if model.audience == .window, !model.settings.monitorHidesListening || model.monitorFilter.state == .listen { await model.refreshListening() }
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
                    let unseen = model.audience == .window ? 1 : Audience.unseenSeconds
                    try? await Task.sleep(until: last + Self.interval(self.rebuildInterval, shownRows: self.shownRows) * unseen, clock: .continuous)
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
        if model.settings.resolveHostNames { model.resolveMissingHosts(window: pass.listed) }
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


    private struct RebuildPass {
        var term: String
        var listed: ConnectionList
    }

    struct RowIndex {
        fileprivate var groups: [MonitorRow]
        fileprivate var cache: MonitorRowCache

        subscript(id: String) -> MonitorRow? {
            cache.row(FlowTraffic.key(id)) ?? groups.first { $0.id == id }
                ?? groups.lazy.compactMap { $0.servers.first { $0.listening != nil && $0.id == id } }.first
        }
    }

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
        let focused: ConnectionList
        if let focus { focused = inRange.narrowed { Self.matchesFocus(focus, $0.app) } }
        else if let section { focused = inRange.narrowed { model.isDecided($0, bySeparator: section.id) } }
        else if let ruleFocus { focused = inRange.narrowed { $0.verdict.matchedRuleID == ruleFocus || $0.verdict.matchedBlocklistID == ruleFocus } }
        else { focused = inRange }
        let searched = query.isEmpty ? focused : focused.narrowed(model.searchMatcher(query))
        let undecided = model.undecidedKeys(among: searched)
        let visible = model.filtered(searched, undecided: undecided)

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
        if rowCache.groups.values.count > 50_000 { rowCache.reset() }
        if owners.count > 50_000 { owners.removeAll(keepingCapacity: true) }
        if ownersLoaded != model.ownerDatabase.isLoaded { owners.removeAll(); rowCache.reset() }
        ownersLoaded = model.ownerDatabase.isLoaded
        let reputations = model.reputationAnswers.compactMapValues { byProvider in
            [ThreatIntelVerdict.Status.malicious, .suspicious, .clean].first { status in byProvider.values.contains { $0.status == status } }
        }
        let resolved = model.resolvedHosts
        let haveNamesChanged = resolved != resolvedHosts || reputations != self.reputations
        (resolvedHosts, self.reputations) = (resolved, reputations)
        let basis = ShownOrder.Basis(grouping: grouping, range: range, span: span, filters: filters, term: term, sortOrder: sortOrder, scope: scope)
        if shownOrder.basis != basis { tracker.reset(); rowCache.reset() }
        if !diffsSnapshots { rowCache.reset() }
        let marks = diffsSnapshots ? tracker.advance(to: visible, now: now) : MonitorSnapshotTracker.Result()
        nextExpiry = marks.nextExpiry
        let listed = visible.appending(marks.gone)
        rowCache.beginPass()
        var built = makeGroups(Contents(connections: listed, listening: listening, undecided: undecided, rates: Self.byKey(model.flowRates),
                                        history: Self.byKey(model.flowHistory), gone: Set(marks.gone.map(\.key)), new: marks.newKeys,
                                        haveNamesChanged: haveNamesChanged), grouping: grouping, sortOrder: sortOrder, owners: model.ownerDatabase)
        rowCache.finishPass()
        lastReusedRows = rowCache.reused; lastBuiltRows = rowCache.built
        if hold, shownOrder.basis == basis { built = shownOrder.applied(to: built) }
        shownOrder = ShownOrder(basis: basis, rows: built)

        self.now = now
        self.groups = built
        self.shownGrouping = grouping
        self.tableGroups = Self.capped(built, grouping: grouping, keeping: keptRow)
        self.emptyReason = reason
        self.hasLoaded = true
        let narrowed = filters.isActive || !query.isEmpty || focus != nil || section != nil || ruleFocus != nil || scope.isActive
        let request = MonitorChartBuilder.Request(grouping: grouping, range: scope.limit(of: span == nil ? range : nil) ?? range, span: span, isNarrowed: narrowed, filters: filters, term: term,
                                                  focus: focus, section: section?.id, ruleFocus: ruleFocus, scope: scope)
        if let next = chartBuilder.next(request, rows: built, model: model, now: now), next != chart { chart = next }
        return RebuildPass(term: term, listed: listed)
    }

    private static func listeningRow(_ socket: ListeningSocket, grouping: ConnectionGrouping) -> MonitorRow {
        MonitorRow(.init(
            id: socket.id, kind: .server, grouping: grouping,
            title: "\(socket.address.contains(":") ? "[\(socket.address)]" : socket.address):\(socket.port)",
            subtitle: grouping == .apps ? nil : socket.app.name, app: socket.app, countryCode: nil, verdict: .allowed,
            location: socket.address == "*" ? "All interfaces" : (socket.isLoopback ? "This Mac only" : "One interface"),
            port: Int(socket.port), portText: PortServices.display(socket.port, transport: "TCP"), sent: 0, received: 0,
            lastSeen: .distantPast, isLive: false, isIncoming: true, childCount: 0, listening: socket))
    }

    static func matchesFocus(_ ref: AppRef, _ app: AppIdentity) -> Bool {
        ref.isSameApp(as: app.ref()) || ref.coversVersion(of: app.ref())
    }

    private struct Contents {
        var connections: ConnectionList
        var listening: [ListeningSocket]
        var undecided: Set<UInt64>
        var rates: [UInt64: RuleRate]
        var history: [UInt64: [RuleRate]]
        var gone: Set<UInt64>
        var new: Set<UInt64>
        var haveNamesChanged: Bool
    }

    private static func byKey<Value>(_ values: [String: Value]) -> [UInt64: Value] {
        Dictionary(values.map { (FlowTraffic.key($0), $1) }, uniquingKeysWith: { first, _ in first })
    }

    private func groupKey(_ c: SharedConnection, title: String, grouping: ConnectionGrouping) -> String {
        switch grouping {
        case .apps: return c.connection.app.id
        case .domains:
            if let known = baseDomains[title] { return known }
            let base = DomainName.baseDomain(of: title)
            baseDomains[title] = base
            return base
        case .countries: return c.connection.endpoint.geo?.countryCode ?? "??"
        case .direction: return c.connection.direction.rawValue
        case .network: return ConnectionGrouping.networkKey(c.connection.endpoint)
        case .helper: return ConnectionGrouping.helperKey(c.connection.app)
        case .flat: return ""
        }
    }

    private func makeGroups(_ contents: Contents, grouping: ConnectionGrouping, sortOrder: [KeyPathComparator<MonitorRow>],
                            owners database: NetworkOwnerDatabase) -> [MonitorRow] {
        let connections = contents.connections
        var rows: [MonitorRow] = [], numbers: [RowArrangement.Row] = []
        var histories: [UInt32: [[RuleRate]]] = [:]
        rows.reserveCapacity(connections.count + contents.listening.count)
        numbers.reserveCapacity(rows.capacity)
        for i in connections.indices {
            let shared = connections.shared(at: i), key = shared.key
            let isUndecided = contents.undecided.contains(key)
            let rate = contents.rates[key] ?? RuleRate(up: 0, down: 0), history = contents.history[key] ?? []
            let isGone = !contents.gone.isEmpty && contents.gone.contains(key), isNew = !contents.new.isEmpty && contents.new.contains(key)
            let entry = rowCache.entry(key) { row in
                guard let known = row.shared, known.isSame(as: shared), row.isUndecided == isUndecided, row.rate == rate, row.history == history,
                      row.isGone == isGone, row.isNew == isNew else { return false }
                return !contents.haveNamesChanged || row.title == displayName(shared) && row.reputation == reputations[shared.connection.endpoint.ip]
            } build: { cache in
                let title = displayName(shared), ip = shared.connection.endpoint.ip
                let owner = owners[ip] ?? database.owner(ip: ip)?.organization ?? ""
                owners[ip] = owner
                var fields = Self.serverRow(shared, title: title, grouping: grouping)
                fields.isUndecided = isUndecided
                (fields.owner, fields.reputation) = (owner, reputations[ip])
                (fields.rate, fields.history) = (rate, history)
                (fields.isGone, fields.isNew) = (isGone, isNew)
                return .init(row: MonitorRow(fields), numbers: cache.numbers(of: shared, group: groupKey(shared, title: title, grouping: grouping),
                                                                             isUndecided: isUndecided, rate: rate))
            }
            rows.append(entry.row)
            numbers.append(entry.numbers)
            if !history.isEmpty { histories[entry.numbers.group, default: []].append(history) }
        }
        for socket in contents.listening {
            let row = Self.listeningRow(socket, grouping: grouping)
            rows.append(row)
            numbers.append(RowArrangement.Row(key: FlowTraffic.key(row.id), value: 0, last: 0, sent: 0, received: 0, up: 0, down: 0,
                                              group: rowCache.number(ofGroup: grouping == .flat ? "" : socket.app.id),
                                              country: RowArrangement.none, place: RowArrangement.none, flags: 0))
        }
        for (i, value) in MonitorRowOrder.values(rows, using: sortOrder).enumerated() { numbers[i].value = value }
        let (order, groups) = RowArrangement.arrange(numbers, groupCount: rowCache.groups.values.count)
        if grouping == .flat { return order.map { rows[Int($0)] } }
        return MonitorRowOrder.sorted(groups.map { group in
            let start = Int(group.start)
            return groupRow(group, rows: rows, servers: order[start..<start + Int(group.count)].map { rows[Int($0)] },
                            history: FlowHistory.sum(histories[group.number] ?? []), grouping: grouping)
        }, using: sortOrder)
    }

    private func groupRow(_ group: RowArrangement.Group, rows: [MonitorRow], servers: [MonitorRow], history: [RuleRate], grouping: ConnectionGrouping) -> MonitorRow {
        let key = rowCache.groups.values[Int(group.number)], first = rows[Int(group.first)]
        let app = first.app, geo = first.shared?.connection.endpoint.geo
        let title: String
        switch grouping {
        case .apps, .flat: title = app?.name ?? ""
        case .domains: title = key
        case .countries: title = geo?.country ?? "Unknown Location"
        case .direction: title = first.shared?.connection.direction.title ?? ""
        case .network: title = ConnectionGrouping.networkTitle(key)
        case .helper: title = app.map(ConnectionGrouping.helperTitle) ?? ""
        }
        let place = group.first_located == RowArrangement.none ? nil : rows[Int(group.first_located)].shared?.connection.endpoint.geo
        let location = group.connections == 0 ? "" : GroupLocation.text(
            connections: Int(group.connections), located: Int(group.located), countries: Int(group.countries), places: Int(group.places),
            cities: Int(group.cities), first: place, groupedByCountry: grouping == .countries)
        return MonitorRow(.init(
            id: "\(grouping.rawValue):\(key)", kind: .group, grouping: grouping, title: title, subtitle: nil,
            app: grouping == .apps ? app : nil, countryCode: grouping == .countries ? key : nil,
            verdict: group.denied == 0 ? (group.would_deny ? .wouldDeny : .allowed) : (group.denied == group.connections ? .denied : .mixed), location: location,
            port: 0, portText: "", sent: group.sent, received: group.received,
            lastSeen: group.connections == 0 ? .distantPast : Date(timeIntervalSinceReferenceDate: group.last), isLive: group.live, isIncoming: false,
            childCount: servers.count, servers: servers, undecidedCount: Int(group.undecided),
            countryCodes: [group.flags.0, group.flags.1, group.flags.2].compactMap(RowArrangement.country),
            rate: RuleRate(up: group.up, down: group.down), history: history))
    }

    private func displayName(_ c: SharedConnection) -> String {
        if let host = c.connection.endpoint.host { return host }
        if let name = resolvedHosts[c.connection.endpoint.ip], !name.isEmpty { return name }
        return c.connection.endpoint.ip
    }

    private static func serverRow(_ shared: SharedConnection, title: String, grouping: ConnectionGrouping) -> MonitorRow.Fields {
        let c = shared.connection, geo = c.endpoint.geo
        var row = MonitorRow.Fields(
            id: c.id, kind: .server, grouping: grouping, title: title,
            subtitle: grouping == .apps ? nil : c.app.name, app: c.app, countryCode: geo?.countryCode,
            verdict: c.isDenied ? .denied : (c.verdict.wouldHave == .deny ? .wouldDeny : .allowed),
            location: geo.map { $0.isLocal ? "Local network" : $0.shortName } ?? "Unknown",
            port: Int(c.servicePort), portText: PortServices.display(c.servicePort, transport: c.endpoint.transport.title), sent: c.bytesSent, received: c.bytesReceived,
            lastSeen: c.lastSeen, isLive: c.isLive, isIncoming: c.direction == .incoming, childCount: 0, shared: shared)
        if let geo, !geo.isLocal, geo.countryCode != "??" { row.countryCodes = [geo.countryCode] }
        return row
    }
}

nonisolated enum MonitorRowOrder {
    static func sorted(_ rows: [MonitorRow], using sortOrder: [KeyPathComparator<MonitorRow>]) -> [MonitorRow] {
        let values = values(rows, using: sortOrder), keys = rows.map { FlowTraffic.key($0.id) }
        return rows.indices.sorted { (values[$0], keys[$0]) < (values[$1], keys[$1]) }.map { rows[$0] }
    }

    static func values(_ rows: [MonitorRow], using sortOrder: [KeyPathComparator<MonitorRow>]) -> [Double] {
        let columns = sortOrder.compactMap { column($0, rows) }
        guard columns.count == sortOrder.count else { return places(rows.indices.sorted { sortOrder.compare(rows[$0], rows[$1]) == .orderedAscending }) { sortOrder.compare(rows[$0], rows[$1]) == .orderedSame } }
        guard columns.count != 1 else { return columns[0] }
        let first = rows.indices.sorted { a, b in columns.lazy.map { ($0[a], $0[b]) }.first { $0 != $1 }.map { $0 < $1 } ?? false }
        return places(first) { a, b in columns.allSatisfy { $0[a] == $0[b] } }
    }

    private static func places(_ order: [Int], areEqual: (Int, Int) -> Bool) -> [Double] {
        var places = [Double](repeating: 0, count: order.count)
        for (before, i) in zip(order, order.dropFirst()) { places[i] = places[before] + (areEqual(before, i) ? 0 : 1) }
        return places
    }

    private static func column(_ comparator: KeyPathComparator<MonitorRow>, _ rows: [MonitorRow]) -> [Double]? {
        let sign: Double = comparator.order == .forward ? 1 : -1
        func by(_ value: (MonitorRow) -> Double) -> [Double] { rows.map { sign * value($0) } }
        func text(_ value: (MonitorRow) -> String) -> [Double] {
            let texts = rows.map(value), different = Array(Set(texts))
            let order = different.indices.sorted { different[$0].localizedStandardCompare(different[$1]) == .orderedAscending }
            let places = places(order) { different[$0].localizedStandardCompare(different[$1]) == .orderedSame }
            let place = Dictionary(uniqueKeysWithValues: zip(different, places))
            return texts.map { sign * (place[$0] ?? 0) }
        }
        let keyPath = comparator.keyPath
        if keyPath == \MonitorRow.lastSeen { return by { $0.lastSeen.timeIntervalSinceReferenceDate } }
        if keyPath == \MonitorRow.sent { return by { Double($0.sent) } }
        if keyPath == \MonitorRow.received { return by { Double($0.received) } }
        if keyPath == \MonitorRow.port { return by { Double($0.port) } }
        if keyPath == \MonitorRow.ruleRank { return by { Double($0.ruleRank) } }
        if keyPath == \MonitorRow.title { return text { $0.title } }
        if keyPath == \MonitorRow.location { return text { $0.location } }
        if keyPath == \MonitorRow.connections { return by { Double($0.connections) } }
        if keyPath == \MonitorRow.total { return by { Double($0.total) } }
        if keyPath == \MonitorRow.firstSeen { return by { $0.firstSeen.timeIntervalSinceReferenceDate } }
        if keyPath == \MonitorRow.localPort { return by { Double($0.localPort) } }
        if keyPath == \MonitorRow.pid { return by { Double($0.pid) } }
        if keyPath == \MonitorRow.totalRate { return by { $0.totalRate } }
        if keyPath == \MonitorRow.historyTotal { return by { $0.historyTotal } }
        if keyPath == \MonitorRow.ruleIDText { return text { $0.ruleIDText } }
        if keyPath == \MonitorRow.reputationRank { return by { Double($0.reputationRank) } }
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
