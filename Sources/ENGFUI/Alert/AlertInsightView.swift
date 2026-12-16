import SwiftUI
import ENGFCore

struct AlertInsightView: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    @State private var showsChecks = false

    private var aiID: String { alert.id.uuidString }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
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
        return VStack(alignment: .leading, spacing: 10) {
            if let recommendation {
                AlertVerdictBanner(recommendation: recommendation)
            } else {
                heading("AI recommendation", symbol: "sparkles")
            }
            if let text {
                ScrollView {
                    Text(text).lineSpacing(2).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                }
                HStack {
                    if model.isAIAnswerOutdated(for: alert) {
                        Label("Newer results below", systemImage: "exclamationmark.triangle.fill")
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
                Button { model.askAIAbout(alert: alert, id: aiID) } label: { Label("Recommend", systemImage: "sparkles") }
                    .glassButton().buttonBorderShape(.capsule).controlSize(.large)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .alertCard(tint: recommendation.map(AlertVerdictBanner.tint))
    }

    private var askAgain: some View {
        Button("Ask Again") { model.clearAIExplanation(for: aiID); model.askAIAbout(alert: alert, id: aiID) }
    }


    private var services: some View {
        let (ip, host) = model.checkTargets(for: alert)
        let results = model.checkResults(for: alert)
        return VStack(alignment: .leading, spacing: 4) {
            HStack {
                heading("Services", symbol: "shield.lefthalf.filled")
                Spacer()
                if ip != nil || host != nil {
                    Button(model.hasLookedUp(alert) ? "More…" : "Check…") { showsChecks = true }
                        .buttonStyle(.link)
                        .popover(isPresented: $showsChecks, arrowEdge: .trailing) {
                            AlertChecksView(alert: alert).environment(model)
                                .presentationBackground(Color(nsColor: .windowBackgroundColor).opacity(ConnectionAlertView.backgroundOpacity))
                        }
                }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    if ip == nil && host == nil {
                        Text(alert.endpoint.host == nil && alert.endpoint.isAddressUnknown ? "No address to check yet" : "Local destination, never sent")
                            .foregroundStyle(.secondary)
                    } else if results.isEmpty {
                        Text("Not checked").foregroundStyle(.secondary)
                    }
                    if let disagreement = model.reputationDisagreement(for: alert) {
                        Text(disagreement).fontWeight(.semibold).foregroundStyle(Theme.attention)
                    }
                    ForEach(results, id: \.text) { result in
                        Text(result.text).foregroundStyle(result.isWarning ? Theme.attention : Color.secondary)
                    }
                }
                .font(.caption).frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 60)
        }
        .alertCard()
    }

    private func heading(_ title: String, symbol: String) -> some View {
        Label(title, systemImage: symbol).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
    }
}

struct AlertSuggestionCard: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert

    var body: some View {
        let advice = model.alertInsight(for: alert).advice
        VStack(alignment: .leading, spacing: 4) {
            Label("Your rules suggest", systemImage: "list.bullet.rectangle")
                .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            if let action = advice.recommendation {
                Text("\(action.title), \(Int((advice.confidence * 100).rounded()))% confidence")
                    .fontWeight(.semibold)
                    .foregroundStyle(action == .deny ? Theme.denied : Theme.allowed)
                    .lineLimit(1)
            } else {
                Text("Not enough to go on").foregroundStyle(.secondary).lineLimit(1)
            }
            Text(advice.reasons.isEmpty ? " " : advice.reasons.prefix(2).joined(separator: ", "))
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
        HStack(spacing: 10) {
            Image(systemName: symbol).font(.title2.weight(.bold)).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text("AI recommends").font(.caption.weight(.semibold)).opacity(0.85)
                Text(recommendation.label).font(.title2.weight(.bold))
            }
            Spacer(minLength: 0)
        }
        .foregroundStyle(.white)
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(tint.gradient, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

extension View {
    func alertCard(tint: Color? = nil) -> some View {
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        return padding(12)
            .background(tint.map { AnyShapeStyle($0.opacity(0.08)) } ?? AnyShapeStyle(.fill.quaternary), in: shape)
            .overlay(shape.strokeBorder((tint ?? Theme.hairline).opacity(0.35)))
    }
}
