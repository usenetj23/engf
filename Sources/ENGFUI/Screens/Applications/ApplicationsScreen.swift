import SwiftUI
import ENGFCore

struct ApplicationsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Set<String> = []
    @State private var filter: ApplicationFilter = .all
    @State private var showInspector = true
    @State private var showGroups = false
    @State private var decision: AppDecisionRequest?

    var body: some View {
        let recorded = model.applications()
        let listing = listing(of: recorded)
        Group {
            if recorded.isEmpty {
                EmptyState(tr("No Applications Yet"), systemImage: "square.grid.2x2",
                           message: tr("Applications appear here the first time they use the network."))
            } else {
                ApplicationsTable(rows: listing.rows, identities: Dictionary(recorded.map { ($0.id, $0.app) }, uniquingKeysWith: { kept, _ in kept }),
                                  selection: $selection, decision: $decision) { showInspector = true }
                    .overlay { if listing.rows.isEmpty { NoMatchingApplications(listing: listing, filter: $filter) } }
            }
        }
        .navigationTitle(listing.scope.name ?? Route.applications.title)
        .navigationSubtitle(listing.subtitle)
        .toolbar { ApplicationsToolbar(filter: $filter, showInspector: $showInspector, showGroups: $showGroups) }
        .columnInspector(isPresented: $showInspector) {
            ApplicationInspector(app: selection.count == 1 ? recorded.first { selection.contains($0.id) } : nil,
                                 decision: $decision, showGroups: $showGroups)
        }
        .sheet(isPresented: $showGroups) { ApplicationGroupsSheet() }
        .appWideDecisionDialog($decision, model: model)
    }

    private func listing(of recorded: [ApplicationSummary]) -> ApplicationListing {
        _ = model.tlsPostureRevision
        let ledger = model.tlsPosture
        return ApplicationListing(all: recorded, found: model.searched(recorded),
                                  scope: .init(id: model.applicationsGroupID, groups: model.appGroups),
                                  filter: filter, tls: { ledger.summary(for: $0) })
    }
}

private struct ApplicationsToolbar: ToolbarContent {
    @Binding var filter: ApplicationFilter
    @Binding var showInspector: Bool
    @Binding var showGroups: Bool

    var body: some ToolbarContent {
        ToolbarItem(placement: .principal) {
            PillSegmented(selection: $filter, options: ApplicationFilter.allCases.map { ($0, $0.title) }, accessibilityLabel: tr("Filter applications"))
        }
        ToolbarItemGroup(placement: .primaryAction) {
            Button { showGroups = true } label: { Label(tr("Application Groups"), systemImage: "square.stack.3d.up") }
                .help(tr("Create and edit application groups"))
            Button { showInspector.toggle() } label: { Label(tr("Inspector"), systemImage: "sidebar.trailing") }
                .help(showInspector ? tr("Hide Inspector") : tr("Show Inspector"))
        }
    }
}

private struct NoMatchingApplications: View {
    @Environment(AppModel.self) private var model
    let listing: ApplicationListing
    @Binding var filter: ApplicationFilter

    var body: some View {
        ContentUnavailableView {
            Label(tr("No Matching Applications"), systemImage: "magnifyingglass")
        } description: {
            Text(listing.emptyReason(search: model.searchText))
        } actions: {
            if listing.canWiden {
                Button(tr("Show All Applications")) {
                    filter = .all
                    model.applicationsGroupID = nil
                }
            }
        }
    }
}

#Preview("Applications") { ApplicationsScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
