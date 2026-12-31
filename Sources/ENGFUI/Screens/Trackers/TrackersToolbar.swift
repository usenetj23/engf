import SwiftUI
import ENGFCore

enum TrackerGrouping: String, CaseIterable, Identifiable {
    case apps, companies

    var id: Self { self }
    var title: String { self == .apps ? tr("Apps") : tr("Companies") }
}

struct TrackersToolbar: ToolbarContent {
    @Binding var grouping: TrackerGrouping
    @Binding var range: TrackerReportRange
    @Binding var showInspector: Bool

    var body: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            PillSegmented(selection: $grouping, options: TrackerGrouping.allCases.map { ($0, $0.title) }, accessibilityLabel: tr("Group by"))
                .help(tr("Group trackers by app or by company"))
        }
        ToolbarItem(placement: .primaryAction) {
            Picker(tr("Time Range"), selection: $range) {
                ForEach(TrackerReportRange.allCases) { period in
                    Text(period.title).tag(period)
                }
            }
            .pickerStyle(.menu)
            .help(tr("How far back to look"))
        }
        ToolbarItem(placement: .primaryAction) {
            let title = showInspector ? tr("Hide Inspector") : tr("Show Inspector")
            Button { showInspector.toggle() } label: { Label(tr("Inspector"), systemImage: "sidebar.trailing") }
                .help(title)
                .accessibilityLabel(title)
        }
    }
}
