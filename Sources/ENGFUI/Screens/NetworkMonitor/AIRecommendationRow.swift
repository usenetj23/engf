import SwiftUI
import ENGFCore

struct VirusTotalRequest: Identifiable {
    let text: String
    var id: String { text }
}

struct AIRecommendationRow: View {
    @Environment(AppModel.self) private var model
    let rec: AIRecommendation
    let connection: Connection?

    var body: some View {
        let tint: Color = switch rec {
        case .block: Theme.denied
        case .allow: Theme.allowed
        case .monitor: Theme.accent
        case .log, .none, .disable: Color.secondary
        case .keep: Theme.allowed
        case .delete: Theme.denied
        }
        HStack(spacing: Theme.Spacing.s) {
            Text(tr("Suggested: \(rec.label)"))
                .font(.caption.weight(.semibold))
                .padding(.horizontal, Theme.Spacing.s).padding(.vertical, Theme.Spacing.chipY)
                .background(tint.opacity(0.15), in: Capsule())
                .foregroundStyle(tint)
            if connection != nil, rec == .monitor { showRelatedButton }
        }
        .padding(.vertical, Theme.Spacing.xxs)
        if let c = connection, [.block, .allow, .monitor].contains(rec) {
            HStack(spacing: Theme.Spacing.s) {
                decision(tr("Allow"), .allow, suggested: rec == .allow, tint: Theme.allowed, for: c)
                decision(tr("Ask Each Time"), .ask, suggested: rec == .monitor, tint: Theme.accent, for: c)
                decision(tr("Block"), .deny, suggested: rec == .block, tint: Theme.denied, for: c)
            }
            .controlSize(.small)
        }
    }

    @ViewBuilder private var showRelatedButton: some View {
        if let c = connection { Button(tr("Show related")) { model.showInMonitor(c) }.controlSize(.small) }
    }

    @ViewBuilder private func decision(_ title: String, _ action: RuleAction, suggested: Bool, tint: Color, for c: Connection) -> some View {
        if suggested {
            Button(title) { model.setDecision(action, for: c) }.buttonStyle(.borderedProminent).tint(tint)
        } else {
            Button(title) { model.setDecision(action, for: c) }
        }
    }
}
