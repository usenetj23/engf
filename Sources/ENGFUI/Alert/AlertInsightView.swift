import SwiftUI
import ENGFCore

struct AlertInsightView: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    @State private var showsChecks = false

    private var aiID: String { alert.id.uuidString }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.panel) {
            if model.aiConfigured || model.aiExplanation(for: aiID) != nil { assistant }
            AlertSuggestionCard(alert: alert)
            if model.hasLookupServices { services }
            if !model.aiConfigured && model.aiExplanation(for: aiID) == nil { Spacer(minLength: 0) }
        }
        .font(.callout)
    }


    private var assistant: some View {
        let text = model.aiExplanation(for: aiID)
        let recommendation = text == nil ? nil : model.aiRecommendation(for: aiID)
        return VStack(alignment: .leading, spacing: Theme.Spacing.panel) {
            if let recommendation {
                AlertVerdictBanner(recommendation: recommendation)
            } else {
                heading(tr("AI recommendation"), symbol: "sparkles")
            }
            if let text {
                ScrollView {
                    Text(text).lineSpacing(2).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                }
                HStack {
                    if model.isAIAnswerOutdated(for: alert) {
                        Label(tr("Newer results below"), systemImage: "exclamationmark.triangle.fill")
                            .font(.caption.weight(.semibold)).foregroundStyle(Theme.attention)
                        Spacer()
                        askAgain.buttonStyle(.borderedProminent).controlSize(.small)
                    } else {
                        askAgain.buttonStyle(.link)
                    }
                }
            } else if model.aiBusy(for: aiID) {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Button { model.askAIAbout(alert: alert, id: aiID) } label: { Label(tr("Recommend"), systemImage: "sparkles") }
                    .glassButton().buttonBorderShape(.capsule).controlSize(.large).drawnAsActive()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .alertCard(tint: recommendation.map(AlertVerdictBanner.tint))
    }

    private var askAgain: some View {
        Button(tr("Ask Again")) { model.clearAIExplanation(for: aiID); model.askAIAbout(alert: alert, id: aiID) }
    }


    private var services: some View {
        let (ip, host) = model.checkTargets(for: alert)
        let results = model.checkResults(for: alert)
        return VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack {
                heading(tr("Services"), symbol: "shield.lefthalf.filled")
                Spacer()
                if model.hasSomethingToCheck(alert) {
                    Button(model.hasLookedUp(alert) ? tr("More…") : tr("Check…")) { showsChecks = true }
                        .buttonStyle(.link)
                        .popover(isPresented: $showsChecks, arrowEdge: .trailing) {
                            AlertChecksView(alert: alert).environment(model)
                                .presentationBackground(Color(nsColor: .windowBackgroundColor).opacity(ConnectionAlertView.backgroundOpacity))
                        }
                }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                    if ip == nil && host == nil {
                        Text(alert.endpoint.host == nil && alert.endpoint.isAddressUnknown ? tr("No address to check yet") : tr("Local destination, never sent"))
                            .foregroundStyle(.secondary)
                    } else if results.isEmpty {
                        Text(tr("Not checked")).foregroundStyle(.secondary)
                    }
                    if let disagreement = model.reputationDisagreement(for: alert) {
                        Text(shown(disagreement)).fontWeight(.semibold).foregroundStyle(Theme.attention)
                    }
                    ForEach(results, id: \.text) { result in
                        Text(shown(result.text)).foregroundStyle(result.isWarning ? Theme.attention : Color.secondary)
                    }
                }
                .font(.caption).frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 60)
        }
        .alertCard()
    }

    private func heading(_ title: String, symbol: String) -> some View {
        AlertHeading(title: title, symbol: symbol)
    }
}

struct AlertHeading: View {
    let title: String
    let symbol: String
    var color = Theme.accent

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            SymbolTile(symbol: symbol, color: color, size: 22)
            Text(title).font(.callout.weight(.semibold)).lineLimit(1)
        }
    }
}

struct AlertSuggestionCard: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert

    var body: some View {
        let advice = model.alertInsight(for: alert).advice
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.s) {
                AlertHeading(title: tr("Your rules suggest"), symbol: "list.bullet.rectangle", color: advice.recommendation?.color ?? Theme.accent)
                Spacer(minLength: 0)
                Text(advice.recommendation.map { tr("\($0.title), \(Int((advice.confidence * 100).rounded()))% confidence") } ?? tr("Not enough to go on"))
                    .foregroundStyle(advice.recommendation == nil ? .secondary : .primary).lineLimit(1).tabularNumbers()
            }
            MeterBar(value: advice.recommendation == nil ? 0 : advice.confidence, total: 1, color: advice.recommendation?.color ?? Theme.accent)
            Text(advice.reasons.isEmpty ? " " : advice.reasons.prefix(2).map { shown($0) }.joined(separator: ", "))
                .font(.caption).foregroundStyle(.secondary)
                .lineLimit(2, reservesSpace: true)
        }
        .font(.callout)
        .frame(maxWidth: .infinity, alignment: .leading)
        .alertCard()
    }
}

struct AlertVerdictBanner: View {
    let recommendation: AIRecommendation

    static func tint(_ recommendation: AIRecommendation) -> Color {
        switch recommendation {
        case .allow, .keep: Theme.allowed
        case .block, .delete: Theme.denied
        case .monitor: Theme.attention
        case .log, .none, .disable: .secondary
        }
    }

    private var symbol: String {
        switch recommendation {
        case .allow, .keep: "checkmark.circle.fill"
        case .block, .delete: "nosign"
        case .monitor: "eye.fill"
        case .log, .none, .disable: "info.circle.fill"
        }
    }

    var body: some View {
        let tint = Self.tint(recommendation)
        HStack(spacing: Theme.Spacing.panel) {
            Image(systemName: symbol).font(.title2.weight(.bold)).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text(tr("AI recommends")).font(.caption.weight(.semibold)).opacity(0.85)
                Text(recommendation.label).font(.title2.weight(.bold))
            }
            Spacer(minLength: 0)
        }
        .foregroundStyle(.white)
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .background(tint.gradient, in: RoundedRectangle(cornerRadius: Theme.Radius.control, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

extension View {
    func alertCard(tint: Color? = nil) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
        return padding(12)
            .background(tint.map { AnyShapeStyle($0.opacity(0.08)) } ?? AnyShapeStyle(.fill.quaternary), in: shape)
            .overlay(shape.strokeBorder((tint ?? Theme.hairline).opacity(0.35)))
    }
}
