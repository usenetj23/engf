import SwiftUI
import ENGFCore

struct ApplicationInspector: View {
    @Environment(AppModel.self) private var model
    let app: ApplicationSummary?
    @Binding var decision: AppDecisionRequest?
    @Binding var showGroups: Bool
    @State private var showsAllRules = false

    var body: some View {
        if let app {
            cards(app)
        } else {
            EmptyState(tr("No Application Selected"), systemImage: "square.grid.2x2",
                       message: tr("Select an application to see its identity, rules and recent connections."))
        }
    }

    private func cards(_ summary: ApplicationSummary) -> some View {
        let identity = summary.app
        return ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                InspectedAppHeader(app: identity, isLive: summary.isLive)
                    .task(id: identity.path) { await model.checkAccessPolicy(for: identity) }
                InspectedAppIdentityCard(app: identity)
                ProgramFlawsCard(app: identity)
                InspectedBinaryCard(path: identity.path, offersLookup: model.offersProgramLookup(identity),
                                    offersScan: model.offersProgramScan(identity))
                InspectedTrafficCard(summary: summary)
                TlsPostureCard(app: identity)
                AccessPolicyCard(app: identity)
                AppLimitsCard(app: identity).id(identity.id)
                RecordingCard(app: identity)
                NewAppWatchCard(app: identity)
                InspectedRulesCard(app: identity, decision: $decision, showsAllRules: $showsAllRules)
                InspectedGroupsCard(app: identity, showGroups: $showGroups)
                InspectedConnectionsCard(app: identity)
            }
            .padding(Theme.Spacing.l)
        }
    }
}
