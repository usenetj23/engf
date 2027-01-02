import SwiftUI
import ENGFCore

struct FilterRulesBanner: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let problem = model.unsavedSetupText { strip("externaldrive.badge.exclamationmark", problem) {} }
        if let problem = model.filterRulesProblem {
            strip("exclamationmark.shield.fill", problem) {
                if let rule = model.configurationProblems.lazy.filter(\.holdsBack).compactMap({ model.rule(id: $0.ruleID) }).first {
                    Button(tr("Show Rule")) { model.selectedRuleID = rule.id; model.navigate(to: .rules) }
                }
                if model.skippedRowsProblem != nil { Button(tr("Go On Without Them")) { model.acceptSkippedRows() } } else if model.holdsFilterBack { acceptButton }
            }
        }
        if !model.holdsFilterBack, let problem = model.skippedRowsProblem {
            strip("exclamationmark.shield.fill", problem) { Button(tr("Go On Without Them")) { model.acceptSkippedRows() } }
        }
        if !model.holdsFilterBack, let problem = model.damagedSettingsProblem {
            strip("exclamationmark.shield.fill", problem) { acceptButton }
        }
    }

    private var acceptButton: some View { Button(tr("Use Defaults")) { model.acceptDamagedSettings() } }

    private func strip(_ symbol: String, _ problem: String, @ViewBuilder action: () -> some View) -> some View {
        HStack(spacing: Theme.Spacing.m) {
            Image(systemName: symbol).foregroundStyle(Theme.attention).accessibilityHidden(true)
            Text(problem).font(.callout).lineLimit(4).help(problem).frame(maxWidth: .infinity, alignment: .leading)
            action()
        }
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .padding([.horizontal, .top], Theme.Spacing.s)
        .accessibilityElement(children: .contain)
    }
}
