import SwiftUI
import ENGFCore

@Observable
final class MonitorViewModel {
    static let defaultSortOrder = [KeyPathComparator(\MonitorRow.lastSeen, order: .reverse)]

    enum HoverRegion { case inspector, list }

    var sortOrder = MonitorViewModel.defaultSortOrder
    var selectedGroupID: String?
    var fitRequest = 0
    var appDecision: AppDecisionRequest?
    var pendingRemoval: [Connection]?
    var pendingHide: AppIdentity?

    private(set) var holdsRowOrder = false
    @ObservationIgnored var holdReleaseDelay: Duration = .milliseconds(600)

    private(set) var groups: [MonitorRow] = []
    private(set) var tableGroups: [MonitorRow] = []
    var rowsByID: RowIndex { RowIndex(groups: groups, cache: factory.cache) }
    private(set) var emptyReason: MonitorEmptyReason?
    private(set) var chart = MonitorChart()
    @ObservationIgnored private var chartBuilder = MonitorChartBuilder()
    private(set) var hasLoaded = false
    private(set) var now = Date()
    private var clockTicks = 0

    @ObservationIgnored private var model: AppModel?
    @ObservationIgnored private var epoch = 0
    @ObservationIgnored var rebuildInterval: Duration = .seconds(1)
    @ObservationIgnored var clockInterval: Duration = .seconds(10)

    private var shownRows: Int {
        tableGroups.reduce(0) { $0 + 1 + (isExpanded($1.id) ? $1.servers.count : 0) }
    }
    @ObservationIgnored private var rebuiltAt: ContinuousClock.Instant?
    @ObservationIgnored private(set) var rebuildCount = 0
    @ObservationIgnored private var clockTask: Task<Void, Never>?
    @ObservationIgnored private var listeningTask: Task<Void, Never>?
    @ObservationIgnored private(set) var search = ConnectionQuery.parse("")
    @ObservationIgnored private var searchTask: Task<Void, Never>?
    @ObservationIgnored var searchDelay: Duration = .milliseconds(300)
    @ObservationIgnored var recentDelay: Duration = .seconds(2)
    @ObservationIgnored private var recentTask: Task<Void, Never>?
    @ObservationIgnored private var revealedID: String?
    @ObservationIgnored private var keptRow: String?
    @ObservationIgnored private var shownGrouping = ConnectionGrouping.apps
    @ObservationIgnored private var pointerRegions: Set<HoverRegion> = []
    @ObservationIgnored private var releaseTask: Task<Void, Never>?
    @ObservationIgnored private var heldOrder = HeldRowOrder()
    @ObservationIgnored private var tracker = MonitorSnapshotTracker()
    @ObservationIgnored private let factory = MonitorRowFactory()
    @ObservationIgnored var diffsSnapshots = true
    @ObservationIgnored private var expiryTask: Task<Void, Never>?
    @ObservationIgnored private var nextExpiry: Date?
    @ObservationIgnored private(set) var lastReusedRows = 0
    @ObservationIgnored private(set) var lastBuiltRows = 0

    var firstColumnTitle: String {
        let grouping = model?.monitorGrouping ?? .apps
        return grouping == .flat ? tr("Server") : tr("\(MonitorRow.groupNoun(grouping)) / Server")
    }


    func start(model: AppModel) {
        stop()
        self.model = model
        search = ConnectionQuery.parse(model.searchText)
        epoch += 1
        rebuildAndObserve()
        listeningTask = Task { [weak model] in
            while !Task.isCancelled, let model {
                if model.audience == .window, !model.settings.monitorHidesListening || model.monitorFilter.state == .listen { await model.refreshListening() }
                try? await Task.sleep(for: .seconds(3))
            }
        }
        clockTask = Task { [weak self] in
            while !Task.isCancelled, let wait = self?.clockInterval {
                try? await Task.sleep(for: wait)
                if Task.isCancelled { return }
                self?.clockTicks &+= 1
            }
        }
    }

    func stop() {
        epoch += 1
        let tasks = [clockTask, listeningTask, searchTask, recentTask, expiryTask, releaseTask]
        tasks.forEach { $0?.cancel() }
        (clockTask, listeningTask, searchTask, recentTask, expiryTask, releaseTask) = (nil, nil, nil, nil, nil, nil)
        model = nil
        pointerRegions = []
        holdsRowOrder = false
    }

    func pointer(_ inside: Bool, over region: HoverRegion) {
        if inside { pointerRegions.insert(region) } else { pointerRegions.remove(region) }
        releaseTask?.cancel()
        releaseTask = nil
        guard pointerRegions.isEmpty else {
            if !holdsRowOrder { holdsRowOrder = true }
            return
        }
        guard holdsRowOrder else { return }
        let wait = holdReleaseDelay
        releaseTask = Task { [weak self] in
            try? await Task.sleep(for: wait)
            guard !Task.isCancelled, let self, self.pointerRegions.isEmpty else { return }
            self.holdsRowOrder = false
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
            if Task.isCancelled { return }
            self?.apply(query)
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
        epoch += 1
        rebuildAndObserve()
    }

    private func rebuildAndObserve() {
        guard let model else { return }
        let scheduledIn = epoch
        let pass = withObservationTracking { rebuild(model) } onChange: { [weak self] in
            Task { @MainActor [weak self] in await self?.rebuildLater(for: model, scheduledIn: scheduledIn) }
        }
        rebuiltAt = .now
        afterRebuild(pass)
    }

    private func rebuildLater(for model: AppModel, scheduledIn: Int) async {
        guard scheduledIn == epoch else { return }
        if let last = rebuiltAt {
            let unseen = model.audience == .window ? 1 : Audience.unseenSeconds
            try? await Task.sleep(until: last + Self.interval(rebuildInterval, shownRows: shownRows) * unseen, clock: .continuous)
            guard scheduledIn == epoch else { return }
        }
        rebuildAndObserve()
    }

    private func afterRebuild(_ pass: Pass) {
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
        openGroupOfRevealed()
        scheduleExpiry()
    }

    private func scheduleExpiry() {
        expiryTask?.cancel(); expiryTask = nil
        guard let at = nextExpiry else { return }
        let scheduledIn = epoch
        expiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(0.1, at.timeIntervalSinceNow) + 0.05))
            guard !Task.isCancelled, let self, self.epoch == scheduledIn else { return }
            self.refresh()
        }
    }


    func isExpanded(_ id: String) -> Bool { model?.monitorExpanded.contains(id) == true }

    func setExpanded(_ id: String, _ value: Bool) {
        guard let model else { return }
        if value { model.monitorExpanded.insert(id) } else { model.monitorExpanded.remove(id) }
        model.monitorOpenedBySearch.remove(id)
    }

    var hasGroups: Bool { groups.contains(where: \.isGroup) }
    var offersCollapseAll: Bool { Self.offersCollapseAll(tableGroups, open: model?.monitorExpanded ?? []) }

    func setAllExpanded(_ value: Bool) {
        model?.monitorOpenedBySearch = []
        guard value else { model?.monitorExpanded.subtract(groups.map(\.id)); return }
        model?.monitorExpanded.formUnion(Self.groupsToOpen(tableGroups, alreadyOpen: model?.monitorExpanded ?? []))
    }

    var connectionRows: [MonitorRow] { groups.flatMap { $0.isGroup ? $0.servers : [$0] } }

    func reveal(_ connectionID: String?) {
        revealedID = connectionID
        keptRow = connectionID
        if let connectionID, rowsByID[connectionID] != nil,
           !tableGroups.contains(where: { $0.id == connectionID || $0.servers.contains { $0.id == connectionID } }) {
            tableGroups = Self.capped(groups, grouping: shownGrouping, keeping: connectionID)
        }
        openGroupOfRevealed()
    }

    private func openGroupOfRevealed() {
        guard let id = revealedID, let owner = groups.first(where: { $0.servers.contains { $0.id == id } }) else { return }
        model?.monitorExpanded.insert(owner.id)
        revealedID = nil
    }


    private struct Pass {
        var term: String
        var listed: ConnectionList
    }

    struct RowIndex {
        fileprivate var groups: [MonitorRow]
        fileprivate var cache: MonitorRowCache

        subscript(id: String) -> MonitorRow? {
            cache.row(ConnectionKey.of(id)) ?? groups.first { $0.id == id }
                ?? groups.lazy.compactMap { $0.servers.first { $0.listening != nil && $0.id == id } }.first
        }
    }

    private func rebuild(_ model: AppModel) -> Pass {
        _ = clockTicks
        rebuildCount += 1
        let passStarted = Date()
        let range = model.monitorRange, filters = model.monitorFilter
        var grouping = model.settings.showLocations || model.monitorGrouping != .countries ? model.monitorGrouping : .apps
        if filters.state == .listen && grouping != .flat { grouping = .apps }
        let sortOrder = self.sortOrder
        let query = search
        let term = query.key
        let isHeld = holdsRowOrder
        let span = model.monitorSpan
        let inRange = model.monitorConnections(now: passStarted)
        let focus = model.monitorFocusApp
        let section = model.monitorFocusSeparator.flatMap { id in model.ruleSeparators.first { $0.id == id } }
        let ruleFocus = model.monitorFocusRule
        let focused: ConnectionList
        if let focus { focused = inRange.narrowed { Self.matchesFocus(focus, $0.app) } }
        else if let section { focused = inRange.narrowed { model.isDecided($0, bySeparator: section.id) } }
        else if let ruleFocus { focused = inRange.narrowed { $0.verdict.matchedRuleID == ruleFocus || $0.verdict.matchedBlocklistID == ruleFocus } }
        else { focused = inRange }
        let searched = model.searched(focused, by: query)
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

        let reason: MonitorEmptyReason? = if !listening.isEmpty { nil }
            else if model.connections.isEmpty { .noConnections }
            else if inRange.isEmpty, scope.isActive { .viewScope(scope.summary) }
            else if inRange.isEmpty { .outOfRange(range) }
            else if focused.isEmpty, let focus { .focusedOnApp(focus) }
            else if focused.isEmpty, let section { .focusedOnSeparator(section.name) }
            else if focused.isEmpty, let ruleFocus { .focusedOnRule(model.focusTitle(rule: ruleFocus) ?? tr("This Rule")) }
            else if searched.isEmpty { .noSearchResults(term) }
            else if visible.isEmpty { .filtered }
            else { nil }

        let haveNamesChanged = factory.prepare(for: model)
        let listing = HeldRowOrder.Listing(grouping: grouping, range: range, span: span, filters: filters, term: term, sortOrder: sortOrder, scope: scope)
        let isSameListing = heldOrder.listing == listing
        if !isSameListing || !diffsSnapshots { factory.forgetRows() }
        if !isSameListing { tracker.reset() }
        let marks = diffsSnapshots ? tracker.advance(to: visible, now: passStarted) : MonitorSnapshotTracker.Result()
        nextExpiry = marks.nextExpiry
        let listed = visible.appending(marks.gone)
        let period = model.monitorPeriod
        let moved = model.moved(by: listed, in: .make(range: period, span: span, now: passStarted))
        let contents = MonitorRowFactory.Contents(connections: listed, listening: listening, undecided: undecided, moved: moved, rates: model.flowRates,
                                                  history: model.flowHistory, gone: Set(marks.gone.map(\.key)), new: marks.newKeys,
                                                  haveNamesChanged: haveNamesChanged)
        let arranged = factory.rows(of: contents, grouping: grouping, sortOrder: sortOrder, owners: model.ownerDatabase)
        (lastReusedRows, lastBuiltRows) = (factory.cache.reused, factory.cache.built)
        let rows = isHeld && isSameListing ? heldOrder.holding(arranged) : arranged
        heldOrder.remember(rows, for: listing)

        (now, groups, shownGrouping) = (passStarted, rows, grouping)
        tableGroups = Self.capped(rows, grouping: grouping, keeping: keptRow)
        (emptyReason, hasLoaded) = (reason, true)
        let narrowed = filters.isActive || !query.isEmpty || focus != nil || section != nil || ruleFocus != nil || scope.isActive
        let request = MonitorChartBuilder.Request(grouping: grouping, range: period, span: span, isNarrowed: narrowed, filters: filters, term: term,
                                                  focus: focus, section: section?.id, ruleFocus: ruleFocus, scope: scope)
        if let next = chartBuilder.next(request, rows: rows, model: model, now: passStarted), next != chart { chart = next }
        return Pass(term: term, listed: listed)
    }

}
