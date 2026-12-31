import SwiftUI
import ENGFCore

struct AlertHeader: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let titlebar: AlertTitlebar
    let isResolving: Bool
    let onAnswerAll: (RuleAction) -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.row) {
            ENGFAppIcon(size: 18)
            Text(model.isSuggestion(alert) ? tr("eNGF: already allowed (monitoring)") : tr("eNGF: new connection"))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            waitingTime
            Spacer(minLength: 0)
            if model.similarAnswer != nil { undoSimilar }
            if model.pendingAlerts.count > 1 {
                pager
                answerAllMenu
            }
        }
        .frame(height: titlebar.height)
        .padding(.leading, titlebar.headerInset)
        .contentShape(Rectangle())
        .gesture(WindowDragGesture())
    }

    private var waitingTime: some View {
        TimelineView(.periodic(from: alert.createdAt, by: 5)) { context in
            if let label = AlertChoices.waitingLabel(seconds: Int(context.date.timeIntervalSince(alert.createdAt))) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .tabularNumbers()
            }
        }
    }

    private var undoSimilar: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            if let similar = model.withdrawableSimilarAnswer {
                Button(tr("Undo Similar"), action: model.withdrawSimilarAnswer)
                    .buttonStyle(.plain)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Theme.accent)
                    .help(tr("Withdraw the rule that allowed \(similar.appName) to \(similar.domain)"))
            }
        }
    }

    private var pager: some View {
        HStack(spacing: Theme.Spacing.xs) {
            Button(action: model.showPreviousAlert) { Image(systemName: "chevron.left") }
                .help(tr("Previous alert"))
                .accessibilityLabel(tr("Previous alert"))
            Text(tr("\(model.alertIndex + 1) of \(model.pendingAlerts.count)"))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .tabularNumbers()
                .padding(.horizontal, Theme.Spacing.xs)
            Button(action: model.showNextAlert) { Image(systemName: "chevron.right") }
                .help(tr("Next alert"))
                .accessibilityLabel(tr("Next alert"))
        }
        .glassButton()
        .buttonBorderShape(.circle)
        .controlSize(.small)
    }

    private var answerAllMenu: some View {
        let count = model.pendingAlerts.count
        return Menu(tr("All")) {
            Button(tr("Allow All \(count)…"), systemImage: "checkmark") { onAnswerAll(.allow) }
            Button(tr("Deny All \(count)…"), systemImage: "nosign") { onAnswerAll(.deny) }
        }
        .menuStyle(.button)
        .glassButton()
        .buttonBorderShape(.capsule)
        .controlSize(.small)
        .fixedSize()
        .disabled(isResolving)
        .help(tr("Answer all \(count) alerts with the Server, Port and Remember choices below"))
        .accessibilityLabel(tr("Answer all alerts"))
    }
}
