import SwiftUI
import ENGFCore

struct InspectedRulesCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity
    @Binding var decision: AppDecisionRequest?
    @Binding var showsAllRules: Bool
    @State private var containing: LocalServicesScreen.ContainTarget?

    var body: some View {
        let rules = showsAllRules ? model.rulesAffecting(app) : model.rules(for: app).sorted { $0.createdAt < $1.createdAt }
        SectionCard(tr("Rules"), symbol: "list.bullet.rectangle.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                Picker(tr("Rules shown"), selection: $showsAllRules) {
                    Text(tr("Its Own")).tag(false)
                    Text(tr("All That Apply")).tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                list(rules)
                decisions
                SecondaryActions { secondary }
                containmentSwitch
            }
        }
        .sheet(item: $containing) { ContainAgentSheet(agent: $0.agent, known: $0.known) }
    }

    @ViewBuilder private func list(_ rules: [Rule]) -> some View {
        if rules.isEmpty {
            Text(showsAllRules ? tr("No rule applies to \(app.name).") : tr("No rules apply specifically to \(app.name)."))
                .font(.callout)
                .foregroundStyle(.secondary)
        } else {
            VStack(spacing: Theme.Spacing.s) {
                ForEach(rules) { InspectedRuleLine(rule: $0) }
            }
        }
    }

    private var decisions: some View {
        AllowDenyAll(app: app) { decision = AppDecisionRequest(app: app, action: $0) }
    }

    @ViewBuilder private var secondary: some View {
        Button(tr("New Rule…"), systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
        if let known = KnownAgent.match(name: app.name, path: app.path) {
            Button(tr("Contain This Agent…"), systemImage: "lock.shield") { containing = .init(agent: app.ref(), known: known) }
                .help(tr("Limit this agent, and every program it starts, to its provider and the servers you tick"))
        }
    }

    @ViewBuilder private var containmentSwitch: some View {
        if let group = model.containmentGroup(for: app.ref()) {
            Toggle(tr("Contained"), isOn: Binding(get: { group.isEnabled }, set: { model.setGroupEnabled(group.id, $0) }))
                .toggleStyle(.switch)
                .help(tr("The rule group \(group.title) limits this agent. Turn it off to lift the limit."))
        }
    }
}

struct InspectedRuleLine: View {
    @Environment(AppModel.self) private var model
    let rule: Rule

    static func caption(_ rule: Rule, group: RuleGroup?) -> String {
        let place = group.map { $0.isEnabled ? $0.title : tr("\($0.title) (off)") }
        let matches = tr("\(rule.matchCount) matches")
        return ([place, rule.lifetime.title, matches] as [String?]).compactMap { $0 }.joined(separator: ", ")
    }

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.s) {
            Toggle(tr("Enable rule"), isOn: Binding(get: { rule.isEnabled }, set: { model.setRuleEnabled(rule.id, $0) }))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
            VStack(alignment: .leading, spacing: Theme.Spacing.line) {
                Text(model.ruleTitle(rule)).font(.callout).lineLimit(2).foregroundStyle(rule.isEnabled ? .primary : .secondary)
                Text(Self.caption(rule, group: model.group(id: rule.groupID))).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            RuleBadge(action: rule.action)
            Button { model.presentRuleEditor(editing: rule) } label: { Image(systemName: "pencil") }
                .buttonStyle(.borderless)
                .help(tr("Edit Rule"))
                .accessibilityLabel(tr("Edit rule"))
        }
    }
}

struct InspectedGroupsCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity
    @Binding var showGroups: Bool

    var body: some View {
        SectionCard(tr("Application Groups"), symbol: "folder.fill", accessory: {
            Button(tr("Manage…")) { showGroups = true }.controlSize(.small)
        }) {
            if model.appGroups.isEmpty {
                Text(tr("No application groups yet.")).font(.callout).foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    ForEach(model.appGroups) { group in
                        Toggle(group.name, isOn: member(of: group.id)).toggleStyle(.checkbox)
                    }
                }
            }
        }
    }

    private func member(of id: UUID) -> Binding<Bool> {
        Binding(get: { model.appGroups.first { $0.id == id }?.contains(app) ?? false },
                set: { isMember in
                    guard let stored = model.appGroups.first(where: { $0.id == id }) else { return }
                    model.updateAppGroup(stored.including(app, isMember))
                })
    }
}
