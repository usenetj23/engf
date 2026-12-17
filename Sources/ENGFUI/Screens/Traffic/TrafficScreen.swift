import SwiftUI
import ENGFCore

struct TrafficScreen: View {
    @Environment(AppModel.self) private var model
    @State private var chosenRange: TrafficRange = .h24
    @State private var chosenAppID: String?
    @State private var confirmClear = false
    @State private var viewMode: TrafficViewMode = .chart
    @State private var graphSelection: GraphTarget?
    @State private var measure: TrafficChartData.Measure = .data
    @State private var cache = TrafficDetailsCache()
    @State private var search = ""

    enum TrafficViewMode: String, CaseIterable, Identifiable {
        case chart = "Chart", graph = "Graph"
        var id: String { rawValue }
    }

    private var graphInspectorNode: TrafficGraphNode? {
        guard viewMode == .graph else { return nil }
        switch graphSelection {
        case .host(let id): return graphData.node(host: id)
        case .device(let ip): return model.lanDeviceRows().first { $0.ip == ip }.map(graphData.node(device:)) ?? graphData.node(address: ip)
        default: return nil
        }
    }

    private var range: TrafficRange { model.viewScope.effective(range: chosenRange) }

    private var appChoice: ViewScope.AppChoice { model.viewScope.effective(appID: chosenAppID) }

    private var appID: String? {
        if case .only(let id) = appChoice { id } else { nil }
    }

    private var hasAppConflict: Bool { appChoice == .none }

    private var details: TrafficDetails { cache.details(model, range: range, appID: appID, search: search) }

    private var report: TrafficReport {
        if hasAppConflict { return .empty(range, appID: chosenAppID) }
        if !showsTimeline, let report = details.narrowedReport { return report }
        return model.trafficReport(range: range, appID: appID)
    }

    private var isNarrowed: Bool { model.narrowing(search: search).isActive }

    private var showsTimeline: Bool { model.viewScope.country == nil && !isNarrowed }
    private var appChoices: [AppIdentity] { model.trafficApplications(range: range) }

    private var appName: String? {
        guard let appID else { return nil }
        return model.viewScope.app.flatMap { $0.id == appID ? $0.name : nil }
            ?? appChoices.first { $0.id == appID }?.name ?? report.topApps.first { $0.app.id == appID }?.app.name ?? appID
    }

    private var isEmptyReport: Bool {
        let t = report.totals
        return t.bytesIn == 0 && t.bytesOut == 0 && t.connections == 0 && t.denied == 0
            && report.topApps.isEmpty && report.topDestinations.isEmpty && report.countries.isEmpty
    }

    var body: some View {
        content
            .navigationTitle(Route.traffic.title)
            .navigationSubtitle(model.viewScope.subtitle("\(range.title), \(appName ?? "all apps")"
                + (model.monitorFilter.isActive ? ", \(FilterSummary.text(model.monitorFilter))" : "")))
            .toolbar { toolbar }
            .modifier(DelayedSearch(text: model.searchText, search: $search))
            .columnInspector(isPresented: Binding(get: { graphInspectorNode != nil }, set: { if !$0 { graphSelection = nil } }), width: InspectorWidth(ideal: 320, max: 400)) {
                if let node = graphInspectorNode {
                    GraphNodeInspector(node: node) { graphSelection = nil }
                }
            }
            .confirmationDialog("Clear traffic history?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Clear History", role: .destructive) { model.clearHistory() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This permanently deletes the traffic history, the recorded connections and the rule match counts stored on this Mac. It can’t be undone.")
            }
    }


    @ViewBuilder private var content: some View {
        let report = report
        if hasAppConflict || isEmptyReport {
            emptyState
        } else if viewMode == .graph {
            TrafficGraphStage(data: graphData, isNarrowed: isNarrowed || model.viewScope.isActive || appID != nil, selection: $graphSelection, score: model.privacyScore, report: report)
        } else {
            let details = details
            let context = showsTimeline ? model.trafficContext(range: range, appID: appID) : nil
            ScrollView {
                LazyVStack(alignment: .leading, spacing: Theme.Spacing.l) {
                    TrafficOverview(report: report, context: context, appID: appID, scope: appName ?? "All apps")
                    if let context {
                        TrafficChartCard(data: TrafficChartData(range: range, samples: report.samples, previous: context.previous?.samples ?? [], measure: measure),
                                         title: measure == .rate ? "Rate over Time" : "Data over Time", spikes: context.spikes, measure: $measure, onOpen: openMonitor)
                    }
                    FlowDiagramCard(data: graphData, onOpen: { openMonitor(search: $0) })
                    if context != nil, !model.viewScope.isActive { InsightCards(score: model.privacyScore) }
                    panels(report)
                    TopTransferCards(apps: details.transfers, onOpen: { openMonitor(search: $0.app.name) })
                    if showsTimeline { VerdictChartCard(data: TrafficChartData(range: range, samples: report.samples)) }
                    PortTrafficCard(ports: details.ports, onOpen: { openMonitor(search: $0) })
                    BrowserSitesCard(browsers: details.browsers, onOpen: { openMonitor(search: $0) })
                }
                .padding(Theme.Spacing.screen)
            }
        }
    }

    private var graphData: GraphData { cache.graphData(model, range: range, appID: appID, search: search) }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No Traffic Recorded", systemImage: "chart.bar.xaxis")
        } description: {
            Text(emptyMessage)
        } actions: {
            if model.viewScope.isActive || isNarrowed {
                Button("Clear Filters") {
                    model.clearViewScope()
                    model.monitorFilter = MonitorFilter()
                    model.searchText = ""
                    search = ""
                }
            }
            if chosenAppID != nil { Button("Show All Apps") { chosenAppID = nil } }
            if chosenRange != .m12 { Button("Show Last 12 Months") { chosenRange = .m12 } }
        }
    }

    private var emptyMessage: String {
        if isNarrowed { return "Nothing matches the current filters." }
        if model.viewScope.isActive { return "No traffic matches \(model.viewScope.summary) in the \(range.title.lowercased())." }
        var text = appName.map { "No traffic from \($0) in the \(range.title.lowercased())." }
            ?? "There is no traffic history for the \(range.title.lowercased()). Traffic is recorded as apps use the network."
        if case .unavailable = model.status { text += " \(model.statusText)." }
        return text
    }

    private func panels(_ report: TrafficReport) -> some View {
        let apps = TopApplicationsCard(apps: report.topApps, canFilter: appID == nil, onOpen: { openMonitor(search: $0.app.name) },
                                       onFilter: { chosenAppID = $0.app.id })
        let destinations = TopDestinationsCard(destinations: report.topDestinations, onOpen: { openMonitor(search: $0.host) })
        let countries = CountriesCard(countries: report.countries, onOpen: { openMonitor(search: $0.country) })
        return TrafficPanelRow(apps: apps, destinations: destinations, countries: model.settings.showLocations ? countries : nil)
    }

    private func openMonitor(search: String) { model.navigate(to: .networkMonitor, search: search) }

    private func openMonitor(_ spike: TrafficSpike) {
        model.navigate(to: .networkMonitor)
        model.monitorSpan = TimeSpan.interval(from: spike.start, to: spike.end.addingTimeInterval(-1))
    }


    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem {
            PillSegmented(selection: $viewMode, options: TrafficViewMode.allCases.map { ($0, $0.rawValue) }, accessibilityLabel: "Traffic view")
        }
        ToolbarItem {
            let limit = model.viewScope.limit(of: chosenRange)
            Picker("Time range", selection: limit.map { .constant($0) } ?? $chosenRange) {
                ForEach(TrafficRange.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.menu)
            .disabled(limit != nil)
            .help(limit != nil ? model.viewScope.limitHelp : "Time range")
        }
        ToolbarItem { ViewScopeButton() }
        ToolbarItem { ConnectionFiltersMenu() }
        ToolbarItem {
            TrafficAppMenu(chosenAppID: $chosenAppID, range: range, title: appName ?? "All Apps")
        }
        ToolbarItemGroup {
            Menu {
                ForEach(TrafficExportKind.allCases) { kind in
                    Button(kind.menuTitle, systemImage: kind.systemImage) { export(kind) }
                }
                Divider()
                Button("Print…", systemImage: "printer") { PrintableTable.print(TrafficExporter.printed(report)) }
            } label: {
                Label("Export", systemImage: "square.and.arrow.up")
            }
            .disabled(isEmptyReport)
            .help("Export the traffic shown")
            .accessibilityLabel("Export traffic")
            Button { confirmClear = true } label: { Label("Clear History…", systemImage: "trash") }
                .disabled(isEmptyReport && model.connections.isEmpty)
                .help("Delete all recorded traffic history")
                .accessibilityLabel("Clear history")
        }
    }



    private func export(_ kind: TrafficExportKind) {
        if let error = TrafficExporter.save(kind, report: report) { model.lastError = error }
    }
}

private struct TrafficPanelRow: View {
    let apps: TopApplicationsCard
    let destinations: TopDestinationsCard
    let countries: CountriesCard?
    @State private var width: CGFloat = 1_000
    private static let narrowest: CGFloat = 280, gap = Theme.Spacing.l

    private func fits(_ columns: CGFloat) -> Bool { width >= columns * Self.narrowest + (columns - 1) * Self.gap }

    var body: some View {
        Group {
            if countries != nil, fits(3) {
                Grid(alignment: .top, horizontalSpacing: Self.gap) { GridRow { apps; destinations; countries } }.cardsOfOneHeight()
            } else if fits(2) {
                Grid(alignment: .top, horizontalSpacing: Self.gap, verticalSpacing: Self.gap) {
                    GridRow { apps; destinations }
                    if let countries { GridRow { countries.gridCellColumns(2) } }
                }
                .cardsOfOneHeight()
            } else {
                VStack(spacing: Self.gap) { apps; destinations; countries }
            }
        }
        .frame(maxWidth: .infinity)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }
}

private struct TrafficAppMenu: View {
    @Environment(AppModel.self) private var model
    @Binding var chosenAppID: String?
    let range: TrafficRange
    let title: String

    var body: some View {
        let choices = model.trafficApplications(range: range)
        Menu {
            TrafficAppPicker(chosenAppID: $chosenAppID, choices: choices).equatable()
        } label: {
            Label(title, systemImage: "square.grid.2x2")
        }
        .help("Show traffic for one application")
        .accessibilityLabel("Application filter")
        .accessibilityValue(title)
    }
}

private struct TrafficAppPicker: View, @MainActor Equatable {
    @Binding var chosenAppID: String?
    let choices: [AppIdentity]

    static func == (a: Self, b: Self) -> Bool { a.chosenAppID == b.chosenAppID && a.choices.map(\.id) == b.choices.map(\.id) }

    var body: some View {
        Picker("Application", selection: $chosenAppID) {
            Text("All Apps").tag(String?.none)
            if !choices.isEmpty { Divider() }
            ForEach(choices) { app in Text(app.name).tag(Optional(app.id)) }
            if let chosenAppID, !choices.contains(where: { $0.id == chosenAppID }) { Text(chosenAppID).tag(Optional(chosenAppID)) }
        }
        .pickerStyle(.inline)
    }
}

struct InsightCards: View {
    let score: PrivacyScore?
    @State private var width: CGFloat = 1_000

    var body: some View {
        Group {
            if width >= 900, let score {
                HStack(alignment: .top, spacing: Theme.Spacing.l) {
                    PrivacyScoreCard(score: score).frame(maxWidth: .infinity)
                    LanDevicesCard().frame(maxWidth: .infinity)
                }
                .cardsOfOneHeight()
            } else {
                VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                    if let score { PrivacyScoreCard(score: score) }
                    LanDevicesCard()
                }
            }
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }
}

struct PrivacyScoreCard: View {
    @Environment(AppModel.self) private var model
    let score: PrivacyScore
    @State private var open: Set<Int> = []

    private var color: Color {
        score.score >= 80 ? Theme.allowed : score.score >= 60 ? Theme.allowed.opacity(0.7)
            : score.score >= 40 ? Theme.attention : Theme.denied
    }

    var body: some View {
        SectionCard("Privacy Score", symbol: "hand.raised.fill", accessory: {
            TagLabel("\(score.grade), \(score.label)", tone: score.score >= 60 ? .success : score.score >= 40 ? .warning : .danger)
        }) {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: Theme.Spacing.l) { ring; reasons.frame(minWidth: 260) }
                    VStack(alignment: .leading, spacing: Theme.Spacing.m) { ring.frame(maxWidth: .infinity); reasons }
                }
                Text("Computed locally from your last 24 hours of connections. Nothing is sent anywhere.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .collapsible()
    }

    private var ring: some View {
        RingGauge(rings: [.init(share: Double(score.score) / 100, color: color)]) {
            VStack(spacing: 0) {
                Text("\(score.score)").font(.egStat)
                Text("of 100").font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(width: 104)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Privacy score \(score.score) of 100")
    }

    @ViewBuilder private var reasons: some View {
        if score.factors.isEmpty {
            Label("Nothing reduced your score in the last 24 hours.", systemImage: "checkmark.circle")
                .font(.callout).foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                ForEach(Array(score.factors.enumerated()), id: \.offset) { index, factor in
                    factorRow(factor, index: index)
                }
            }
        }
    }

    @ViewBuilder private func factorRow(_ factor: PrivacyScore.Factor, index: Int) -> some View {
        let isOpen = open.contains(index)
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Button {
                if isOpen { open.remove(index) } else { open.insert(index) }
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    Image(systemName: factor.bad ? "minus.circle.fill" : "plus.circle.fill")
                        .foregroundStyle(factor.bad ? Theme.attention : Theme.allowed)
                    Text(factor.text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if factor.penalty > 0 {
                        Text("\u{2212}\(factor.penalty)").font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.right").font(.caption2.weight(.semibold)).foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(isOpen ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(factor.text), \(isOpen ? "expanded" : "collapsed")")
            if isOpen {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    if !factor.rule.isEmpty { Text(factor.rule).font(.caption).foregroundStyle(.secondary) }
                    ForEach(factor.examples, id: \.self) { example in
                        Text(example).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2).textSelection(.enabled)
                    }
                    if let source = factor.source, let target = Self.target(source) {
                        Button(target.title, systemImage: "arrow.right.circle") { model.navigate(to: target.route) }
                            .controlSize(.small)
                    }
                }
                .padding(.leading, 22)
            }
        }
    }

    static func target(_ source: PrivacyScore.Source) -> (route: Route, title: String)? {
        switch source {
        case .trackers: (.trackers, "Show Tracker Rules")
        case .beaconing, .suspiciousPorts: (.detections, "Show Detections")
        case .criticalAlerts, .warnings: (.alerts, "Show Alerts")
        case .encryptedTraffic: (.networkMonitor, "Show Network Monitor")
        }
    }
}

#Preview("Traffic") { TrafficScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
#Preview("Traffic wide") { TrafficScreen().environment(AppModel.preview).frame(width: 1600, height: 800) }
