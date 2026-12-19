import ENGFCore
import SwiftUI

struct RuleDetail: View {
    let rule: Rule
    let suggestion: RuleSuggestionKind?
    let screen: RulesScreen
    @Environment(AppModel.self) private var model
    @State private var isConfirmingDelete = false

    private var aiID: String { AppModel.aiRuleID(rule) }

    var body: some View {
        Form {
            RuleSummarySection(rule: rule)
            RuleInspectorApplication(rule: rule)
            RuleInspectorConnection(rule: rule)
            if case .interface(let primary)? = rule.routeVia, let fallback = rule.linkFallback {
                Section("Link Quality Switch") {
                    LabeledContent("Rule", value: fallback.phrase(primary: primary))
                    if let state = model.linkQualityDescription(of: rule) {
                        LabeledContent("Using", value: state.state)
                        Text(state.detail).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            }
            informationSection
            RuleScopeSection(rule: rule)
            if !rule.notes.isEmpty {
                Section("Notes") {
                    Text(rule.notes).font(.callout).textSelection(.enabled)
                }
            }
            Section("How this rule is evaluated") {
                Text(model.explanation(for: rule)).font(.callout).fixedSize(horizontal: false, vertical: true)
                if let suggestion { RuleTidyUpRow(rule: rule, kind: suggestion, isConfirmingDelete: $isConfirmingDelete) }
            }
            aiSection
            RuleActivitySection(rule: rule)
            Section { buttons }
        }
        .formStyle(.grouped)
        .confirmationDialog("Delete this rule?", isPresented: $isConfirmingDelete, titleVisibility: .visible) {
            Button("Delete Rule", role: .destructive) { model.deleteRule(rule.id) }
            Button("Cancel", role: .cancel, action: {})
        } message: {
            Text("“\(model.ruleTitle(rule))” will be removed. This can’t be undone.")
        }
    }

    @ViewBuilder
    private var informationSection: some View {
        let serviceInfos = AppleServiceInfo.infos(matching: rule)
        if !serviceInfos.isEmpty {
            Section("Information") {
                ForEach(serviceInfos, id: \.self) { info in
                    VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                        Text(info.domains.joined(separator: ", "))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.accent)
                        Text(info.text)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .textSelection(.enabled)
                }
                Text("Hosts as listed by Apple for macOS and its services.")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
    }

    @ViewBuilder
    private var aiSection: some View {
        if model.aiConfigured || model.aiExplanation(for: aiID) != nil || model.aiBusy(for: aiID) {
            Section("AI Explanation") {
                if model.aiBusy(for: aiID) {
                    HStack(spacing: Theme.Spacing.s) {
                        ProgressView().controlSize(.small)
                        Text("Asking the model…").font(.caption).foregroundStyle(.secondary)
                    }
                } else if let text = model.aiExplanation(for: aiID) {
                    Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if let recommendation = model.aiRecommendation(for: aiID) {
                        Text("AI suggests: \(recommendation.label)").font(.callout.weight(.semibold))
                    }
                    Button("Ask again") { model.clearAIExplanation(for: aiID); model.askAIAbout(rule: rule) }
                        .controlSize(.small)
                } else {
                    Button("Explain this rule", systemImage: "sparkles") { model.askAIAbout(rule: rule) }
                        .controlSize(.small)
                }
            }
        }
    }

    private var buttons: some View {
        HStack {
            if !model.isBuiltIn(rule) {
                Button("Edit…") { model.presentRuleEditor(editing: rule) }
            }
            Button("Duplicate") { screen.duplicate([rule.id]) }
            Spacer()
            if model.isBuiltIn(rule) {
                Button("Restore Built-in Rules") { model.restoreBuiltInRules() }
                    .disabled(model.changedBuiltInRuleCount == 0)
            } else {
                Button("Delete…", role: .destructive) { screen.requestDelete([rule.id]) }
            }
        }
    }
}
