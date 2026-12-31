import SwiftUI
import ENGFCore

struct IncidentsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection: String?
    @State private var filter = IncidentFilter.all
    @State private var reviewFilter = ReviewFilter.all
    @State private var showInspector = true

    var body: some View {
        let all = model.incidents
        let shown = filtered(all)
        IncidentsTable(incidents: shown, selection: $selection)
            .navigationTitle(Route.incidents.title)
            .navigationSubtitle(subtitle(all))
            .toolbar {
                ToolbarItem {
                    Picker(tr("Show"), selection: $filter) {
                        ForEach(IncidentFilter.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.menu)
                    .help(tr("Show only some incidents"))
                }
                ToolbarItem {
                    Picker(tr("State"), selection: $reviewFilter) {
                        ForEach(ReviewFilter.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.menu)
                    .help(tr("Show only open, reviewed or resolved incidents"))
                }
                ToolbarItem {
                    Button(tr("Detections"), systemImage: "scope") { model.navigate(to: .detections) }
                        .help(tr("Choose what eNGF looks for and what it does about each kind of finding"))
                }
                ToolbarItem {
                    Button(tr("Inspector"), systemImage: "sidebar.trailing") { showInspector.toggle() }
                        .help(tr("Show or hide the selected incident's timeline and techniques"))
                }
            }
            .columnInspector(isPresented: $showInspector, width: .wide) {
                Group {
                    if let id = selection, let incident = all.first(where: { $0.id == id }) {
                        IncidentInspector(incident: incident)
                    } else {
                        ContentUnavailableView(tr("No Incident Selected"), systemImage: "sidebar.trailing")
                    }
                }
            }
    }

    private func subtitle(_ all: [Incident]) -> String {
        let open = all.filter { model.reviewState(of: $0) == .open }.count
        let base = tr("\(all.count) incidents")
        return open == all.count ? base : tr("\(base), \(open) open")
    }

    private func filtered(_ incidents: [Incident]) -> [Incident] {
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        return incidents.filter {
            filter.includes($0) && reviewFilter.includes(model.reviewState(of: $0)) && (needle.isEmpty || $0.title.localizedCaseInsensitiveContains(needle))
        }
    }
}
