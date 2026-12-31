import SwiftUI
import ENGFCore

struct TrafficScreen: View {
    @Environment(AppModel.self) private var model
    @State private var chosenRange: TrafficRange = .h24
    @State private var chosenAppID: String?
    @State private var viewMode: TrafficViewMode = .chart
    @State private var graphSelection: GraphTarget?
    @State private var measure: TrafficChartData.Measure = .data
    @State private var cache = TrafficDetailsCache()
    @State private var search = ""
    @State private var isClearing = false
    @State private var isAsking = false

    enum TrafficViewMode: String, CaseIterable, Identifiable {
        case chart = "Chart", graph = "Graph"
        var id: String { rawValue }
        var title: String { self == .chart ? tr("Chart") : tr("Graph") }
    }


    private var range: TrafficRange { model.viewScope.effective(range: chosenRange) }

    private var appChoice: ViewScope.AppChoice { model.viewScope.effective(appID: chosenAppID) }

    private var appID: String? {
        if case .only(let id) = appChoice { id } else { nil }
    }

    private var hasAppConflict: Bool { appChoice == .none }

    private var isNarrowed: Bool { model.narrowing(search: search).isActive }

    private var showsTimeline: Bool { model.viewScope.country == nil && !isNarrowed }

    private var details: TrafficDetails { cache.details(model, range: range, appID: appID, search: search) }

    private var graphData: GraphData { cache.graphData(model, range: range, appID: appID, search: search) }

    private var report: TrafficReport {
        if hasAppConflict { return .empty(range, appID: chosenAppID) }
        if !showsTimeline, let report = details.narrowedReport { return report }
        return model.trafficReport(range: range, appID: appID)
    }

    private var appName: String? {
        guard let appID else { return nil }
        if let app = model.viewScope.app, app.id == appID { return app.name }
        if let app = model.trafficApplications(range: range).first(where: { $0.id == appID }) { return app.name }
        return report.topApps.first { $0.app.id == appID }?.app.name ?? appID
    }

    private var subtitle: String {
        let filters = model.monitorFilter.isActive ? ", \(FilterSummary.text(model.monitorFilter))" : ""
        return model.viewScope.subtitle("\(range.title), \(appName ?? tr("all apps"))" + filters)
    }

    private var graphInspectorNode: TrafficGraphNode? {
        guard viewMode == .graph else { return nil }
        switch graphSelection {
        case .host(let id): return graphData.node(host: id)
        case .device(let ip): return model.lanDeviceRows().first { $0.ip == ip }.map(graphData.node(device:)) ?? graphData.node(address: ip)
        default: return nil
        }
    }


    var body: some View {
        let report = report
        stage(report)
            .navigationTitle(Route.traffic.title)
            .navigationSubtitle(subtitle)
            .toolbar { toolbar(report) }
            .sheet(isPresented: $isAsking) { AskTrafficSheet() }
            .clearTrafficQuestion(isPresented: $isClearing, clear: model.clearHistory)
            .modifier(DelayedSearch(text: model.searchText, search: $search))
            .columnInspector(isPresented: Binding(get: { graphInspectorNode != nil }, set: { if !$0 { graphSelection = nil } }), width: .wide) {
                if let node = graphInspectorNode {
                    GraphNodeInspector(node: node) { graphSelection = nil }
                }
            }
    }

    @ViewBuilder private func stage(_ report: TrafficReport) -> some View {
        if hasAppConflict || report.isBlank {
            TrafficEmptyState(message: emptyMessage, offers: emptyOffers, choose: take)
        } else if viewMode == .graph {
            TrafficGraphStage(data: graphData, isNarrowed: isNarrowed || model.viewScope.isActive || appID != nil, selection: $graphSelection, score: model.privacyScore, report: report)
        } else {
            ScrollView { cards(report) }
        }
    }

    private func cards(_ report: TrafficReport) -> some View {
        let details = details
        let context = showsTimeline ? model.trafficContext(range: range, appID: appID) : nil
        return LazyVStack(alignment: .leading, spacing: Theme.Spacing.l) {
            TrafficOverview(report: report, context: context, appID: appID, scope: appName ?? tr("All apps"))
            if let context {
                TrafficChartCard(data: TrafficChartData(range: range, samples: report.samples, previous: context.previous?.samples ?? [], measure: measure),
                                 title: measure == .rate ? tr("Rate over Time") : tr("Data over Time"), spikes: context.spikes, measure: $measure, onOpen: openMonitor)
            }
            FlowDiagramCard(data: graphData, onOpen: { openMonitor(search: $0) })
            if context != nil, !model.viewScope.isActive { InsightCards(score: model.privacyScore) }
            TrafficPanelRow(
                apps: TopApplicationsCard(apps: report.topApps, canFilter: appID == nil, onOpen: { openMonitor(search: $0.app.name) },
                                          onFilter: { chosenAppID = $0.app.id }),
                destinations: TopDestinationsCard(destinations: report.topDestinations, onOpen: { openMonitor(search: $0.host) }),
                countries: model.settings.showLocations ? CountriesCard(countries: report.countries, onOpen: { openMonitor(search: $0.country) }) : nil)
            TopTransferCards(apps: details.transfers, onOpen: { openMonitor(search: $0.app.name) })
            if showsTimeline { VerdictChartCard(data: TrafficChartData(range: range, samples: report.samples)) }
            PortTrafficCard(ports: details.ports, onOpen: { openMonitor(search: $0) })
            BrowserSitesCard(browsers: details.browsers, onOpen: { openMonitor(search: $0) })
        }
        .padding(Theme.Spacing.screen)
    }

    @ToolbarContentBuilder private func toolbar(_ report: TrafficReport) -> some ToolbarContent {
        ToolbarItem {
            PillSegmented(selection: $viewMode, options: TrafficViewMode.allCases.map { ($0, $0.title) }, accessibilityLabel: tr("Traffic view"))
        }
        ToolbarItem { rangePicker }
        ToolbarItem { ViewScopeButton() }
        ToolbarItem { ConnectionFiltersMenu() }
        ToolbarItem { TrafficAppMenu(chosenAppID: $chosenAppID, range: range, title: appName ?? tr("All Apps")) }
        ToolbarItemGroup {
            if model.aiConfigured {
                Button(tr("Ask About Traffic…"), systemImage: "sparkles") { isAsking = true }
                    .help(tr("Ask about your traffic in plain words"))
            }
            TrafficExportMenu(report: report)
            ClearTrafficButton(isDisabled: report.isBlank && model.connections.isEmpty, isAsking: $isClearing)
        }
    }

    private var rangePicker: some View {
        let limit = model.viewScope.limit(of: chosenRange)
        return Picker(tr("Time range"), selection: limit.map { .constant($0) } ?? $chosenRange) {
            ForEach(TrafficRange.allCases) { range in Text(range.title).tag(range) }
        }
        .pickerStyle(.menu)
        .disabled(limit != nil)
        .help(limit != nil ? model.viewScope.limitHelp : tr("Time range"))
    }


    private var emptyMessage: String {
        let isFallback = !model.status.isFiltering && model.status != .off
        return TrafficEmptyState.message(isNarrowed: isNarrowed, scope: model.viewScope.isActive ? model.viewScope.summary : nil,
                                         period: range.phrase, appName: appName, status: isFallback ? model.statusText : nil)
    }

    private var emptyOffers: [TrafficEmptyState.Offer] {
        var offers: [TrafficEmptyState.Offer] = []
        if model.viewScope.isActive || isNarrowed { offers.append(.clearFilters) }
        if chosenAppID != nil { offers.append(.allApps) }
        if chosenRange != .m12 { offers.append(.year) }
        return offers
    }

    private func take(_ offer: TrafficEmptyState.Offer) {
        switch offer {
        case .clearFilters:
            model.clearViewScope()
            model.monitorFilter = MonitorFilter()
            model.searchText = ""
            search = ""
        case .allApps: chosenAppID = nil
        case .year: chosenRange = .m12
        }
    }


    private func openMonitor(search: String) {
        model.navigate(to: .networkMonitor, search: search)
    }

    private func openMonitor(_ spike: TrafficSpike) {
        model.navigate(to: .networkMonitor)
        model.monitorSpan = TimeSpan.interval(from: spike.start, to: spike.end.addingTimeInterval(-1))
    }
}

extension TrafficReport {
    var isBlank: Bool {
        totals == TrafficTotals() && topApps.isEmpty && topDestinations.isEmpty && countries.isEmpty
    }
}

#Preview("Traffic") {
    TrafficScreen()
        .environment(AppModel.preview)
        .frame(width: 1000, height: 700)
}

#Preview("Traffic wide") {
    TrafficScreen()
        .environment(AppModel.preview)
        .frame(width: 1600, height: 800)
}
