import ENGFCore
import SwiftUI

struct RuleSummarySection: View {
    @Environment(AppModel.self) private var model
    let rule: Rule

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if let group = model.group(id: rule.groupID) { RuleGroupCaption(group: group) }
                Group {
                    Text(model.ruleTitle(rule)).font(.headline)
                    Text(RuleSentence.make(rule, appGroups: model.appGroups, routeText: model.routeText, serverText: model.serverText)).font(.callout).foregroundStyle(.secondary)
                }
                .textSelection(.enabled)
            }
            SegmentedChoice(title: tr("Action"),
                            selection: Binding { model.rule(id: rule.id)?.action ?? rule.action } set: { model.setRuleAction(rule.id, $0) },
                            options: RuleAction.allCases.filter { $0 != .pass || rule.action == .pass }.map { ($0, $0.title) })
            if rule.isUnapproved {
                Button { model.approveRule(rule.id) } label: {
                    Label(tr("Approve Rule"), systemImage: "checkmark.seal").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
            Toggle(tr("Enabled"), isOn: Binding { rule.isEnabled } set: { model.setRuleEnabled(rule.id, $0) })
            Toggle(tr("Priority rule"), isOn: Binding { rule.isPriority } set: { model.setRulePriority(rule.id, $0) })
                .disabled(model.isTopToBottom)
        }
    }
}

struct RuleScopeSection: View {
    @Environment(AppModel.self) private var model
    let rule: Rule

    var body: some View {
        Section(tr("Scope")) {
            LabeledContent(tr("Expires"), value: rule.lifetime == .forever ? tr("Never##choice") : rule.lifetime.title)
            if case .until = rule.lifetime {
                LabeledContent(tr("Time left")) { TimeLeftTag(lifetime: rule.lifetime) }
            }
            if let group = model.group(id: rule.groupID) {
                LabeledContent(tr("Profiles"), value: model.profileSummary(for: group))
            }
            if let listID = rule.exceptionForBlocklistID, let list = model.blocklists.first(where: { $0.id == listID }) {
                LabeledContent(tr("Exception for"), value: list.name)
            }
        }
    }
}

struct RuleActivitySection: View {
    let rule: Rule

    var body: some View {
        Section(tr("Activity")) {
            LiveRuleNumbers(rule: rule) { activity in
                Grid(horizontalSpacing: Theme.Spacing.m) {
                    GridRow {
                        ForEach(figures(activity), id: \.title) { RuleInspectorFigure(title: $0.title, value: $0.value) }
                    }
                }
            }
        }
    }

    private func figures(_ activity: RuleActivity) -> [(title: String, value: String)] {
        [(tr("Matches"), Formatting.count(activity.matches)),
         (tr("Last match"), activity.lastMatched == nil ? tr("Never") : Formatting.relativeTime(from: activity.lastMatched)),
         (tr("Created"), Formatting.shortDate(rule.createdAt))]
    }
}

struct RuleTidyUpRow: View {
    @Environment(AppModel.self) private var model
    let rule: Rule
    let kind: RuleSuggestionKind
    @Binding var isConfirmingDelete: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            HStack {
                TagLabel(kind.tag, tone: kind.tone)
                Text(tr("Tidy Up suggestion")).font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                if rule.isEnabled {
                    Button(tr("Turn Off")) { model.setRuleEnabled(rule.id, false) }
                }
                Button(tr("Delete…"), role: .destructive) { isConfirmingDelete = true }
            }
        }
    }
}

private struct RuleGroupCaption: View {
    let group: RuleGroup

    var body: some View {
        HStack(spacing: Theme.Spacing.row) {
            RoundedRectangle(cornerRadius: 3, style: .continuous)
                .fill(Theme.color(for: group.color))
                .frame(width: 8, height: 8)
                .accessibilityHidden(true)
            Text(group.isEnabled ? group.title : tr("\(group.title) (off)"))
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
        }
    }
}

private struct RuleInspectorFigure: View {
    let title: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.callout.weight(.semibold))
                .tabularNumbers()
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .accessibilityElement(children: .combine)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
