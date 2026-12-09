import SwiftUI
import Observation
import ENGFCore

@MainActor @Observable
final class MonitorViewModel {
    var sortOrder: [KeyPathComparator<MonitorRow>]
    var selectedGroupID: String?
    private(set) var holdsRowOrder = false
    @ObservationIgnored var holdReleaseDelay: Duration = .milliseconds(600)
    var appDecision: AppDecisionRequest?

    private(set) var groups: [MonitorRow] = []
    private(set) var rowsByID: [String: MonitorRow] = [:]
    private(set) var emptyReason: MonitorEmptyReason?
    private(set) var hasLoaded = false
    private(set) var now = Date()
    private var tick = 0

    @ObservationIgnored private var model: AppModel?
    @ObservationIgnored private var generation = 0
    @ObservationIgnored var rebuildInterval: Duration = .seconds(1)
    private static let longList = 200
    private static let longListFactor = 4
    private static let largestSeededGroup = 50

    static func interval(_ base: Duration, shownRows: Int) -> Duration {
        shownRows > longList ? base * longListFactor : base
    }

    private var shownRows: Int {
        groups.reduce(0) { $0 + 1 + (isExpanded($1.id) ? $1.servers.count : 0) }
    }
    @ObservationIgnored private var rebuiltAt: ContinuousClock.Instant?
    @ObservationIgnored private(set) var rebuildCount = 0
    @ObservationIgnored private var tickTask: Task<Void, Never>?
    @ObservationIgnored private var lastSearch = ""
    @ObservationIgnored private var pendingReveal: String?
    @ObservationIgnored private var hoveredRegions: Set<HoverRegion> = []
    @ObservationIgnored private var holdRelease: Task<Void, Never>?
    @ObservationIgnored private var shownOrder = ShownOrder()
    @ObservationIgnored private var baseDomains: [String: String] = [:]

    init() {
        sortOrder = [KeyPathComparator(\MonitorRow.lastSeen, order: .reverse)]
    }

    var firstColumnTitle: String {
        switch model?.monitorGrouping ?? .apps {
        case .apps: "Application / Server"
        case .domains: "Domain / Server"
        case .countries: "Country / Server"
        }
    }


    func start(model: AppModel) {
        stop()
        self.model = model
        generation += 1
        track()
        tickTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(10))
                guard !Task.isCancelled, let self else { return }
                self.tick &+= 1
            }
        }
    }

    func stop() {
        generation += 1
        tickTask?.cancel(); tickTask = nil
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
        if !model.monitorExpansionSeeded, let first = groups.first {
            if first.servers.count <= Self.largestSeededGroup { model.monitorExpanded.insert(first.id) }
            model.monitorExpansionSeeded = true
        }
        if pass.term != lastSearch {
            lastSearch = pass.term
            if !pass.term.isEmpty { model.monitorExpanded.formUnion(groups.map(\.id)) }
        }
        applyPendingReveal()
    }


    func isExpanded(_ id: String) -> Bool { model?.monitorExpanded.contains(id) ?? false }

    func setExpanded(_ id: String, _ value: Bool) {
        if value { model?.monitorExpanded.insert(id) } else { model?.monitorExpanded.remove(id) }
    }

    func reveal(_ connectionID: String?) {
        pendingReveal = connectionID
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

    private func rebuild(_ model: AppModel) -> RebuildPass {
        _ = tick
        rebuildCount += 1
        let now = Date()
        let range = model.monitorRange
        let grouping = model.settings.showLocations || model.monitorGrouping != .countries ? model.monitorGrouping : .apps
        let filters = model.monitorFilter
        let sortOrder = self.sortOrder
        let term = model.searchText.trimmingCharacters(in: .whitespaces)
        let hold = holdsRowOrder
        let inRange = model.connectionsSince(now.addingTimeInterval(-range.duration))
        let focus = model.monitorFocusApp
        let section = model.monitorFocusSeparator.flatMap { id in model.ruleSeparators.first { $0.id == id } }
        let ruleFocus = model.monitorFocusRule
        let focused: ArraySlice<Connection>
        if let focus { focused = inRange.filter { Self.matchesFocus(focus, $0.app) }[...] }
        else if let section { focused = inRange.filter { model.isDecided($0, bySeparator: section.id) }[...] }
        else if let ruleFocus { focused = inRange.filter { $0.verdict.matchedRuleID == ruleFocus || $0.verdict.matchedBlocklistID == ruleFocus }[...] }
        else { focused = inRange }
        let searched = term.isEmpty ? focused : focused.filter(model.matchesSearch)[...]
        let undecided = model.undecidedIDs(among: searched)
        var visible = filters.isActive ? searched.filter(filters.accepts)[...] : searched
        if filters.decision == .undecided { visible = visible.filter { undecided.contains($0.id) }[...] }

        let reason: MonitorEmptyReason?
        if model.connections.isEmpty { reason = .noConnections }
        else if inRange.isEmpty { reason = .outOfRange(range) }
        else if focused.isEmpty, let focus { reason = .focusedOnApp(focus) }
        else if focused.isEmpty, let section { reason = .focusedOnSeparator(section.name) }
        else if focused.isEmpty, let ruleFocus { reason = .focusedOnRule(model.focusTitle(rule: ruleFocus) ?? "This Rule") }
        else if searched.isEmpty { reason = .noSearchResults(term) }
        else if visible.isEmpty { reason = .filtered }
        else { reason = nil }

        if baseDomains.count > 50_000 { baseDomains.removeAll(keepingCapacity: true) }
        var built = Self.makeGroups(from: visible, grouping: grouping, sortOrder: sortOrder, resolvedHosts: model.resolvedHosts,
                                    undecided: undecided, baseDomains: &baseDomains)
        let basis = ShownOrder.Basis(grouping: grouping, range: range, filters: filters, term: term, sortOrder: sortOrder)
        if hold, shownOrder.basis == basis { built = shownOrder.applied(to: built) }
        shownOrder = ShownOrder(basis: basis, rows: built)
        var rows: [String: MonitorRow] = [:]
        for g in built { rows[g.id] = g; for s in g.servers { rows[s.id] = s } }

        self.now = now
        self.groups = built
        self.rowsByID = rows
        self.emptyReason = reason
        self.hasLoaded = true
        return RebuildPass(term: term)
    }

    static func matchesFocus(_ ref: AppRef, _ app: AppIdentity) -> Bool {
        ref.isSameApp(as: app.ref())
    }

    private static func makeGroups(from list: ArraySlice<Connection>, grouping: ConnectionGrouping, sortOrder: [KeyPathComparator<MonitorRow>],
                                   resolvedHosts: [String: String], undecided: Set<String>,
                                   baseDomains: inout [String: String]) -> [MonitorRow] {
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
            }
        }
        var buckets: [String: [Connection]] = [:]
        for c in list { buckets[key(c), default: []].append(c) }

        let groups = buckets.map { k, cs -> MonitorRow in
            let first = cs[0]
            let title: String
            switch grouping {
            case .apps: title = first.app.name
            case .domains: title = k
            case .countries: title = first.endpoint.geo?.country ?? "Unknown Location"
            }
            let location = GroupLocation.text(for: cs, groupedByCountry: grouping == .countries)
            let denied = cs.filter(\.isDenied).count
            let servers = MonitorRowOrder.sorted(cs.map { c in
                var row = serverRow(c, grouping: grouping, resolvedHosts: resolvedHosts)
                row.isUndecided = undecided.contains(c.id)
                return row
            }, using: sortOrder)
            return MonitorRow(
                id: "\(grouping.rawValue):\(k)", kind: .group, grouping: grouping, title: title, subtitle: nil,
                app: grouping == .apps ? first.app : nil, countryCode: grouping == .countries ? k : nil,
                verdict: denied == 0 ? (cs.contains { $0.verdict.wouldHave == .deny } ? .wouldDeny : .allowed) : (denied == cs.count ? .denied : .mixed), location: location,
                port: 0, portText: "", sent: cs.reduce(0) { $0 + $1.bytesSent }, received: cs.reduce(0) { $0 + $1.bytesReceived },
                lastSeen: cs.map(\.lastSeen).max() ?? .distantPast, isLive: cs.contains { $0.isLive }, isIncoming: false,
                childCount: cs.count, servers: servers, connection: nil, undecidedCount: servers.filter(\.isUndecided).count,
                countryCodes: Self.flagCodes(of: cs))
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
        row.countryCodes = flagCodes(of: [c])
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
        return nil
    }
}

private struct ShownOrder {
    struct Basis: Equatable {
        var grouping: ConnectionGrouping
        var range: TrafficRange
        var filters: MonitorFilter
        var term: String
        var sortOrder: [KeyPathComparator<MonitorRow>]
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
