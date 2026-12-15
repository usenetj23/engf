import SwiftUI
import ENGFCore

struct IncidentsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection: String?
    @State private var filter = IncidentFilter.all
    @State private var showInspector = true

    var body: some View {
        let all = model.incidents
        let shown = filtered(all)
        IncidentsTable(incidents: shown, selection: $selection)
            .navigationTitle(Route.incidents.title)
            .navigationSubtitle(all.count == 1 ? "1 incident" : "\(all.count) incidents")
            .toolbar {
                ToolbarItem {
                    Picker("Show", selection: $filter) {
                        ForEach(IncidentFilter.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.menu)
                    .help("Show only some incidents")
                }
                ToolbarItem {
                    Button("Detections", systemImage: "scope") { model.navigate(to: .detections) }
                        .help("Choose what eNGF looks for and what it does about each kind of finding")
                }
                ToolbarItem {
                    Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                        .help("Show or hide the selected incident's timeline and techniques")
                }
            }
            .inspector(isPresented: $showInspector) {
                Group {
                    if let id = selection, let incident = all.first(where: { $0.id == id }) {
                        IncidentInspector(incident: incident)
                    } else {
                        ContentUnavailableView("No Incident Selected", systemImage: "sidebar.trailing")
                    }
                }
                .inspectorColumnWidth(min: 280, ideal: 340, max: 480)
            }
    }

    private func filtered(_ incidents: [Incident]) -> [Incident] {
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        return incidents.filter {
            filter.includes($0) && (needle.isEmpty || $0.title.localizedCaseInsensitiveContains(needle))
        }
    }
}
