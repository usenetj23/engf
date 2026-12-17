import SwiftUI
import ENGFCore

enum TrackerGrouping: String, CaseIterable, Identifiable {
    case apps, companies
    var id: String { rawValue }
    var title: String { self == .apps ? "Apps" : "Companies" }
}

struct TrackersScreen: View {
    @Environment(AppModel.self) private var model
    @AppStorage("engf.trackers.range") private var range: TrackerReportRange = .d7
    @AppStorage("engf.trackers.grouping") private var grouping: TrackerGrouping = .apps
    @AppStorage("engf.trackers.showInspector") private var showInspector = true
    @State private var selectedApp: String?
    @State private var selectedCompany: String?

    var body: some View {
        let report = model.trackerReport(range: range)
        let apps = grouping == .apps ? filteredApps(report).map(TrackerAppRow.init) : []
        let companies = grouping == .companies ? filteredCompanies(report).map(TrackerCompanyRow.init) : []

        Group {
            if model.trackerCatalog.isEmpty {
                EmptyState("Tracker Data Unavailable", systemImage: "exclamationmark.triangle",
                           message: "eNGF could not read its built-in list of known trackers.")
            } else if report.isEmpty {
                ContentUnavailableView {
                    Label("No Trackers Seen", systemImage: Route.trackers.symbolName)
                } description: {
                    Text("No app contacted a known tracker in the \(range.title.lowercased()).")
                } actions: {
                    if range != .all { Button("Show All History") { range = .all } }
                }
            } else {
                VStack(spacing: Theme.Spacing.m) {
                    TrackerListStatus()
                    Group {
                        switch grouping {
                        case .apps: appTable(apps)
                        case .companies: companyTable(companies)
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
                    .overlay {
                        if (grouping == .apps ? apps.isEmpty : companies.isEmpty) { ContentUnavailableView.search(text: model.searchText) }
                    }
                }
                .padding(Theme.Spacing.screen)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle(Route.trackers.title)
        .navigationSubtitle(subtitle(report))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                PillSegmented(selection: $grouping, options: TrackerGrouping.allCases.map { ($0, $0.title) }, accessibilityLabel: "Group by")
                    .help("Group trackers by app or by company")
            }
            ToolbarItem(placement: .primaryAction) {
                Picker("Time Range", selection: $range) {
                    ForEach(TrackerReportRange.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu)
                .help("How far back to look")
            }
            ToolbarItem(placement: .primaryAction) {
                Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                    .help(showInspector ? "Hide Inspector" : "Show Inspector")
                    .accessibilityLabel(showInspector ? "Hide Inspector" : "Show Inspector")
            }
        }
        .columnInspector(isPresented: $showInspector, width: InspectorWidth(ideal: 320)) {
            Group {
                switch grouping {
                case .apps: TrackersAppInspector(entry: report.apps.first { $0.id == selectedApp })
                case .companies: TrackersCompanyInspector(entry: report.companies.first { $0.id == selectedCompany })
                }
            }
        }
    }

    private func subtitle(_ report: TrackerReport) -> String {
        guard !report.isEmpty else { return range.title }
        let trackers = Set(report.apps.flatMap { $0.contacts.map(\.tracker.id) }).count
        return "\(report.apps.count) \(report.apps.count == 1 ? "app" : "apps"), \(trackers) \(trackers == 1 ? "tracker" : "trackers") from \(report.companies.count) \(report.companies.count == 1 ? "company" : "companies"), \(range.title.lowercased())"
    }


    private var needle: String { model.searchText.trimmingCharacters(in: .whitespaces) }

    private func filteredApps(_ report: TrackerReport) -> [AppTrackers] {
        guard !needle.isEmpty else { return report.apps }
        return report.apps.filter { a in
            a.app.name.localizedCaseInsensitiveContains(needle)
                || a.contacts.contains { $0.host.localizedCaseInsensitiveContains(needle) || $0.tracker.company.localizedCaseInsensitiveContains(needle)
                    || $0.tracker.name.localizedCaseInsensitiveContains(needle) }
        }
    }

    private func filteredCompanies(_ report: TrackerReport) -> [CompanyTrackers] {
        guard !needle.isEmpty else { return report.companies }
        return report.companies.filter { c in
            c.company.localizedCaseInsensitiveContains(needle)
                || c.contacts.contains { $0.app.name.localizedCaseInsensitiveContains(needle) || $0.contact.host.localizedCaseInsensitiveContains(needle)
                    || $0.contact.tracker.name.localizedCaseInsensitiveContains(needle) }
        }
    }


    private func appTable(_ rows: [TrackerAppRow]) -> some View {
        ListTable(rows, name: "trackers.apps", label: "Applications that contacted trackers", columns: [
            OutlineColumn(id: "block", title: "Block", ideal: 48, min: 48, order: nil) { row in
                let state = model.trackerBlocking(for: row.app)
                guard state.blockable > 0 else { return CellContent(help: TrackerBlockSwitch.help(state, row.app)) }
                return .checkbox(state.isOn, .init(id: "block", label: "Block this app’s trackers"), help: TrackerBlockSwitch.help(state, row.app))
            },
            OutlineColumn(id: "application", title: "Application", ideal: 200, min: 130, order: KeyPathComparator(\.app.name)) {
                CellContent(parts: [CellContent.icon($0.app, size: 20), .text($0.app.name)], help: $0.app.name)
            },
            count("trackers", "Trackers", \.trackerCount),
            list("companies", "Companies", \.companies),
            count("connections", "Connections", \.connections, ideal: 112),
            count("blocked", "Blocked", \.blocked, color: NSColor(Theme.denied)),
            lastSeen(\.lastSeen),
        ], fill: "companies", sortedBy: KeyPathComparator(\.connections, order: .reverse), selection: $selectedApp.asSet(), perform: { _, row in
            model.setTrackersBlocked(!model.trackerBlocking(for: row.app).isOn, for: row.app)
        })
    }

    private func companyTable(_ rows: [TrackerCompanyRow]) -> some View {
        ListTable(rows, name: "trackers.companies", label: "Tracker companies", columns: [
            OutlineColumn(id: "company", title: "Company", ideal: 170, min: 120, order: KeyPathComparator(\.id)) { .text($0.id, help: $0.id) },
            list("trackers", "Trackers", \.trackers),
            count("apps", "Apps", \.appCount, ideal: 56),
            count("connections", "Connections", \.connections, ideal: 112),
            count("blocked", "Blocked", \.blocked, color: NSColor(Theme.denied)),
            lastSeen(\.lastSeen),
        ], fill: "trackers", sortedBy: KeyPathComparator(\.connections, order: .reverse), selection: $selectedCompany.asSet())
    }

    private func count<Row>(_ id: String, _ title: String, _ value: any KeyPath<Row, Int> & Sendable, ideal: CGFloat = 68, color: NSColor? = nil) -> OutlineColumn<Row> {
        OutlineColumn(id: id, title: title, ideal: ideal, isTrailing: true, order: KeyPathComparator(value)) { row in
            let value = row[keyPath: value]
            return .number(Formatting.count(value), color: color.map { value > 0 ? $0 : .secondaryLabelColor } ?? .labelColor)
        }
    }

    private func list<Row>(_ id: String, _ title: String, _ value: KeyPath<Row, String>) -> OutlineColumn<Row> {
        OutlineColumn(id: id, title: title, ideal: 220, min: 100, order: nil) { .text($0[keyPath: value], color: .secondaryLabelColor, help: $0[keyPath: value]) }
    }

    private func lastSeen<Row>(_ value: any KeyPath<Row, Date> & Sendable) -> OutlineColumn<Row> {
        OutlineColumn(id: "lastSeen", title: "Last Seen", ideal: 96, min: 70, order: KeyPathComparator(value)) {
            .text(Formatting.relativeTime(from: $0[keyPath: value]), color: .secondaryLabelColor)
        }
    }
}

nonisolated struct TrackerAppRow: Identifiable, Sendable {
    let id: String, app: AppIdentity, trackerCount: Int, companies: String, connections: Int, blocked: Int, lastSeen: Date

    init(_ entry: AppTrackers) {
        (id, app, trackerCount, companies) = (entry.id, entry.app, entry.trackerCount, entry.companies.joined(separator: ", "))
        (connections, blocked, lastSeen) = (entry.connections, entry.blocked, entry.lastSeen)
    }
}

nonisolated struct TrackerCompanyRow: Identifiable, Sendable {
    let id: String, trackers: String, appCount: Int, connections: Int, blocked: Int, lastSeen: Date

    init(_ entry: CompanyTrackers) {
        (id, trackers, appCount) = (entry.id, entry.trackers.joined(separator: ", "), entry.appCount)
        (connections, blocked, lastSeen) = (entry.connections, entry.blocked, entry.lastSeen)
    }
}

private struct TrackerListStatus: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if !model.isTrackerListBlocking {
            Card(padding: Theme.Spacing.m) { HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "shield.slash").font(.title3).foregroundStyle(Theme.attention).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Known Trackers is off").fontWeight(.semibold)
                    Text("Trackers are allowed unless a rule or another blocklist blocks them.").font(.callout).foregroundStyle(.secondary)
                }
                Spacer(minLength: Theme.Spacing.s)
                Button("Turn On") { model.setTrackerListEnabled(true) }
            } }
            .accessibilityElement(children: .combine)
        }
    }
}

struct TrackerBlockSwitch: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        let state = model.trackerBlocking(for: app)
        Toggle("Block this app’s trackers", isOn: Binding(get: { state.isOn }, set: { model.setTrackersBlocked($0, for: app) }))
            .toggleStyle(.switch)
            .disabled(state.blockable == 0)
            .help(Self.help(state, app))
    }

    static func help(_ state: TrackerBlocking, _ app: AppIdentity) -> String {
        if state.blockable == 0 { return "\(app.name) contacted only trackers that apps need." }
        if state.isOn { return "\(app.name) can’t reach its trackers. Turn off to remove the rules." }
        if state.blocked > 0 { return "\(state.blocked) of \(state.blockable) tracker domains are blocked. Turn on to block the rest." }
        return "Adds a rule that denies each tracker \(app.name) contacted."
    }
}

#Preview("Trackers") { TrackersScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
