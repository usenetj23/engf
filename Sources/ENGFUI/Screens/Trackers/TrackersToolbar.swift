import SwiftUI
import ENGFCore

enum TrackerGrouping: String, CaseIterable, Identifiable {
    case apps, companies

    var id: Self { self }
    var title: String { rawValue.capitalized }
}

struct TrackersToolbar: ToolbarContent {
    @Binding var grouping: TrackerGrouping
    @Binding var range: TrackerReportRange
    @Binding var showInspector: Bool

    var body: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            PillSegmented(selection: $grouping, options: TrackerGrouping.allCases.map { ($0, $0.title) }, accessibilityLabel: "Group by")
                .help("Group trackers by app or by company")
        }
        ToolbarItem(placement: .primaryAction) {
            Picker("Time Range", selection: $range) {
                ForEach(TrackerReportRange.allCases) { period in
                    Text(period.title).tag(period)
                }
            }
            .pickerStyle(.menu)
            .help("How far back to look")
        }
        ToolbarItem(placement: .primaryAction) {
            let title = showInspector ? "Hide Inspector" : "Show Inspector"
            Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                .help(title)
                .accessibilityLabel(title)
        }
    }
}
