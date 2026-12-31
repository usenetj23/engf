import SwiftUI
import ENGFCore

struct TrackersScreen: View {
    @Environment(AppModel.self) private var model
    @AppStorage("engf.trackers.range") private var range = TrackerReportRange.d7
    @AppStorage("engf.trackers.grouping") private var grouping = TrackerGrouping.apps
    @AppStorage("engf.trackers.showInspector") private var showInspector = true
    @State private var selectedApp: String?
    @State private var selectedCompany: String?

    var body: some View {
        let report = model.trackerReport(range: range)
        Group {
            if model.trackerCatalog.isEmpty {
                EmptyState(tr("Tracker Data Unavailable"), systemImage: "exclamationmark.triangle",
                           message: tr("eNGF could not read its built-in list of known trackers."))
            } else if report.isEmpty {
                TrackersNothingSeen(range: $range)
            } else {
                VStack(spacing: Theme.Spacing.m) {
                    TrackerListStatus()
                    table(report)
                }
                .padding(Theme.Spacing.screen)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle(Route.trackers.title)
        .navigationSubtitle(report.summary(over: range))
        .toolbar { TrackersToolbar(grouping: $grouping, range: $range, showInspector: $showInspector) }
        .columnInspector(isPresented: $showInspector) {
            switch grouping {
            case .apps: TrackersAppInspector(entry: report.apps.first { $0.id == selectedApp })
            case .companies: TrackersCompanyInspector(entry: report.companies.first { $0.id == selectedCompany })
            }
        }
    }

    @ViewBuilder private func table(_ report: TrackerReport) -> some View {
        let tables = TrackerTables(model: model)
        switch grouping {
        case .apps:
            let rows = report.apps(matching: model.searchText).map(TrackerAppRow.init)
            searched(tables.apps(rows, selection: $selectedApp.asSet()), isEmpty: rows.isEmpty)
        case .companies:
            let rows = report.companies(matching: model.searchText).map(TrackerCompanyRow.init)
            searched(tables.companies(rows, selection: $selectedCompany.asSet()), isEmpty: rows.isEmpty)
        }
    }

    private func searched(_ table: some View, isEmpty: Bool) -> some View {
        table
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .overlay { if isEmpty { ContentUnavailableView.search(text: model.searchText) } }
    }
}

private struct TrackersNothingSeen: View {
    @Binding var range: TrackerReportRange

    private var message: String {
        switch range {
        case .h1: tr("No app contacted a known tracker in the last hour.")
        case .h24: tr("No app contacted a known tracker in the last 24 hours.")
        case .d7: tr("No app contacted a known tracker in the last 7 days.")
        case .d30: tr("No app contacted a known tracker in the last 30 days.")
        case .all: tr("No app contacted a known tracker in the recorded history.")
        }
    }

    var body: some View {
        ContentUnavailableView {
            Label(tr("No Trackers Seen"), systemImage: Route.trackers.symbolName)
        } description: {
            Text(message)
        } actions: {
            if range != .all {
                Button(tr("Show All History")) { range = .all }
            }
        }
    }
}

#Preview("Trackers") {
    TrackersScreen()
        .environment(AppModel.preview)
        .frame(width: 1000, height: 700)
}
