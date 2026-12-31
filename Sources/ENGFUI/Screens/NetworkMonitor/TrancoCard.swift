import SwiftUI
import ENGFCore

struct TrancoCard: View {
    @Environment(AppModel.self) private var model
    let domain: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.trancoBusy.contains(domain) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking Tranco…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let rank = model.trancoRanks[domain] {
                if let latest = rank.latest {
                    LabeledContent(tr("Tranco rank"), value: latest.formatted())
                    LabeledContent(tr("Best in \(rank.days.count) days"), value: (rank.best ?? latest).formatted())
                } else {
                    Text(tr("\(domain) is not among the most popular sites. That does not make it unsafe.")).font(.callout)
                }
                Button(tr("Look up again")) { model.lookUpAtTranco(domain) }.controlSize(.small)
            } else {
                Button(tr("Look Up \(domain) at Tranco…"), systemImage: "chart.bar") { model.lookUpAtTranco(domain) }
            }
            if let problem = model.trancoProblems[domain] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
        .tabularNumbers()
    }
}
