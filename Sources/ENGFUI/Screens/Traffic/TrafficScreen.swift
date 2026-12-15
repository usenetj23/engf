import SwiftUI
import ENGFCore

struct TrafficScreen: View {
    @Environment(AppModel.self) private var model
    @State private var chosenRange: TrafficRange = .h24
    @State private var chosenAppID: String?
    @State private var confirmClear = false
    @State private var viewMode: TrafficViewMode = .chart
    @State private var selectedGraphNode: String?
    @State private var measure: TrafficChartData.Measure = .data

    enum TrafficViewMode: String, CaseIterable, Identifiable {
        case chart = "Chart", graph = "Graph"
        var id: String { rawValue }
    }

    private var graphInspectorNode: TrafficGraphNode? {
        guard viewMode == .graph, let id = selectedGraphNode else { return nil }
        return graphNodes.first { $0.id == id }
    }

    private var range: TrafficRange { model.viewScope.effective(range: chosenRange) }

    private var appChoice: ViewScope.AppChoice { model.viewScope.effective(appID: chosenAppID) }

    private var appID: String? {
        if case .only(let id) = appChoice { id } else { nil }
    }

    private var hasAppConflict: Bool { appChoice == .none }

    private var scopedConnections: [Connection] {
        model.viewScope.filter(model.connectionsInRange(range)).filter { appID == nil || $0.app.id == appID }
    }

    private var report: TrafficReport {
        if hasAppConflict { return .empty(range, appID: chosenAppID) }
        let scope = model.viewScope
        if scope.country != nil {
            return scope.apply(to: AppModel.trafficReport(from: scopedConnections, range: range, appID: appID, showLocations: model.settings.showLocations))
        }
        return model.trafficReport(range: range, appID: appID)
    }

    private var showsTimeline: Bool { model.viewScope.country == nil }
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
            .navigationSubtitle(model.viewScope.subtitle("\(range.title), \(appName ?? "all apps")"))
            .toolbar { toolbar }
            .inspector(isPresented: Binding(get: { graphInspectorNode != nil }, set: { if !$0 { selectedGraphNode = nil } })) {
                if let node = graphInspectorNode {
                    GraphNodeInspector(node: node) { selectedGraphNode = nil }
                        .inspectorColumnWidth(min: 280, ideal: 320, max: 400)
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
            TrafficGraphStage(nodes: graphNodes, selectedID: $selectedGraphNode, score: model.privacyScore, report: report)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: Theme.Spacing.l) {
                    TrafficStatTiles(totals: report.totals, scope: appName ?? "all apps")
                    if showsTimeline {
                        TrafficRateTiles(peaks: TrafficChartData(range: range, samples: report.samples, measure: .rate), appID: appID)
                        if !model.viewScope.isActive { InsightCards(score: model.privacyScore) }
                        TrafficChartCard(data: TrafficChartData(range: range, samples: report.samples, measure: measure),
                                         title: measure == .rate ? "Rate over Time" : "Data over Time", measure: $measure)
                    }
                    panels(report)
                    TopTransferCards(apps: showsTimeline ? model.allApplicationTraffic(range: range, appID: appID)
                                                          : AppModel.applicationTraffic(from: scopedConnections),
                                     onOpen: { openMonitor(search: $0.app.name) })
                    if showsTimeline { VerdictChartCard(samples: report.samples) }
                    PortTrafficCard(connections: scopedConnections, onOpen: { openMonitor(search: $0) })
                    BrowserSitesCard(browsers: BrowserSites.summarize(scopedConnections), onOpen: { openMonitor(search: $0) })
                }
                .padding(Theme.Spacing.screen)
            }
        }
    }

    private var graphNodes: [TrafficGraphNode] {
        TrafficGraphNode.make(from: scopedConnections, resolved: model.resolvedHosts)
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No Traffic Recorded", systemImage: "chart.bar.xaxis")
        } description: {
            Text(emptyMessage)
        } actions: {
            if model.viewScope.isActive { Button("Clear Filter") { model.clearViewScope() } }
            if chosenAppID != nil { Button("Show All Apps") { chosenAppID = nil } }
            if chosenRange != .m12 { Button("Show Last 12 Months") { chosenRange = .m12 } }
        }
    }

    private var emptyMessage: String {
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
        let showCountries = model.settings.showLocations
        return ViewThatFits(in: .horizontal) {
            Grid(alignment: .top, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.l) {
                GridRow {
                    apps.frame(minWidth: 280).gridCellColumns(1)
                    destinations.frame(minWidth: 280)
                    if showCountries { countries.frame(minWidth: 280) }
                }
            }
            Grid(alignment: .top, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.l) {
                GridRow { apps.frame(minWidth: 280); destinations.frame(minWidth: 280) }
                if showCountries { GridRow { countries.gridCellColumns(2) } }
            }
            VStack(spacing: Theme.Spacing.l) { apps; destinations; if showCountries { countries } }
        }
    }

    private func openMonitor(search: String) { model.navigate(to: .networkMonitor, search: search) }


    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem {
            PillSegmented(selection: $viewMode, options: TrafficViewMode.allCases.map { ($0, $0.rawValue) }, accessibilityLabel: "Traffic view")
        }
        ToolbarItem {
            let limit = model.viewScope.limit(of: chosenRange)
            PillSegmented(selection: limit.map { .constant($0) } ?? $chosenRange,
                          options: TrafficRange.allCases.map { ($0, $0.label) }, accessibilityLabel: "Time range")
                .disabled(limit != nil)
                .help(limit != nil ? model.viewScope.limitHelp : "")
        }
        ToolbarItem { ViewScopeButton() }
        ToolbarItem {
            Menu {
                Picker("Application", selection: $chosenAppID) {
                    Text("All Apps").tag(String?.none)
                    if !appChoices.isEmpty { Divider() }
                    ForEach(appChoices) { app in Text(app.name).tag(Optional(app.id)) }
                    if let chosenAppID, !appChoices.contains(where: { $0.id == chosenAppID }) { Text(chosenAppID).tag(Optional(chosenAppID)) }
                }
                .pickerStyle(.inline)
            } label: {
                Label(appName ?? "All Apps", systemImage: "square.grid.2x2")
            }
            .help("Show traffic for one application")
            .accessibilityLabel("Application filter")
            .accessibilityValue(appName ?? "All Apps")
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

private struct PrivacyScoreCard: View {
    @Environment(AppModel.self) private var model
    let score: PrivacyScore
    @State private var open: Set<Int> = []

    private var color: Color {
        score.score >= 80 ? Theme.allowed : score.score >= 60 ? Theme.allowed.opacity(0.7)
            : score.score >= 40 ? Theme.attention : Theme.denied
    }

    var body: some View {
        SectionCard("Privacy Score", accessory: {
            TagLabel("\(score.grade), \(score.label)", tone: score.score >= 60 ? .success : score.score >= 40 ? .warning : .danger)
        }) {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.m) {
                    Text("\(score.score)").font(.egStat).foregroundStyle(color).accessibilityLabel("Privacy score \(score.score) of 100")
                    Text("of 100").font(.callout).foregroundStyle(.secondary)
                    ProgressView(value: Double(score.score), total: 100).tint(color).frame(maxWidth: 260)
                        .accessibilityHidden(true)
                }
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
                Text("Computed locally from your last 24 hours of connections. Nothing is sent anywhere.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .collapsible()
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

private struct TrafficStatTiles: View {
    let totals: TrafficTotals
    let scope: String

    private struct Tile: Identifiable {
        let id: String, label: String, value: String, caption: String, color: Color
    }

    private var tiles: [Tile] {
        let allowed = max(0, totals.connections - totals.denied)
        return [
            Tile(id: "in", label: "Downloaded", value: Formatting.bytes(totals.bytesIn), caption: "Received by \(scope)", color: Theme.incoming),
            Tile(id: "out", label: "Uploaded", value: Formatting.bytes(totals.bytesOut), caption: "Sent by \(scope)", color: Theme.outgoing),
            Tile(id: "conn", label: "Connections", value: Formatting.count(totals.connections), caption: "As recorded at the time", color: .secondary),
            Tile(id: "allowed", label: "Allowed", value: Formatting.count(allowed), caption: "Allowed when they happened", color: Theme.allowed),
            Tile(id: "denied", label: "Denied", value: Formatting.count(totals.denied), caption: "Denied when they happened", color: Theme.denied),
        ]
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: Theme.Spacing.m) { ForEach(tiles) { tile($0).frame(minWidth: 150) } }
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: Theme.Spacing.m, alignment: .top)], spacing: Theme.Spacing.m) {
                ForEach(tiles) { tile($0) }
            }
        }
    }

    private func tile(_ t: Tile) -> some View {
        Card(padding: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    RoundedRectangle(cornerRadius: 2).fill(t.color).frame(width: 8, height: 8).accessibilityHidden(true)
                    Text(t.label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                }
                Text(t.value).font(.egStat).lineLimit(1).minimumScaleFactor(0.7)
                Text(t.caption).font(.caption).foregroundStyle(.secondary).lineLimit(1).tabularNumbers()
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(t.label)
        .accessibilityValue("\(t.value), \(t.caption)")
    }
}

private struct TrafficRateTiles: View {
    let peaks: TrafficChartData
    let appID: String?
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            if let appID {
                tile("Current Rate", model.appRates[appID] ?? 0, peak: nil, color: .secondary)
            } else {
                tile("Download Rate", model.liveInRate, peak: peaks.peakReceived, color: Theme.incoming)
                tile("Upload Rate", model.liveOutRate, peak: peaks.peakSent, color: Theme.outgoing)
            }
        }
    }

    private func tile(_ label: String, _ rate: Double, peak: Double?, color: Color) -> some View {
        let value = Formatting.rate(rate)
        let detail = peak.map { "Peak \(Formatting.rate($0))" } ?? "Sent and received"
        return Card(padding: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    RoundedRectangle(cornerRadius: 2).fill(color).frame(width: 8, height: 8).accessibilityHidden(true)
                    Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                }
                Text(value).font(.egStat).lineLimit(1).minimumScaleFactor(0.7).tabularNumbers()
                Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(1).tabularNumbers()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
        .accessibilityValue("\(value), \(detail)")
    }
}

#Preview("Traffic") { TrafficScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
#Preview("Traffic wide") { TrafficScreen().environment(AppModel.preview).frame(width: 1600, height: 800) }
