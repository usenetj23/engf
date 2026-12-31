import ENGFCore
import SwiftUI

struct RuleEditorForm: View {
    let request: RuleEditorRequest
    @Environment(AppModel.self) private var model
    @State private var draft: RuleDraft
    @State private var part: RulePart?
    @State private var profileChanges: [UUID: Bool] = [:]
    @State private var previewedRule: Rule?
    @State private var routingShown = false

    init(request: RuleEditorRequest, part: RulePart = .action) {
        self.request = request
        _part = State(initialValue: part)
        _draft = State(initialValue: RuleDraft(rule: request.rule))
    }

    var body: some View {
        let built = draft.build(now: Date())
        let problems = problems(built)
        let editor = HStack(spacing: 0) {
            parts
            Divider()
            VStack(spacing: 0) {
                Form { fields }
                    .formStyle(.grouped).scrollContentBackground(.hidden)
                if !problems.isEmpty { list(problems) }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        return VStack(spacing: 0) {
            RuleHeadline(draft: draft, built: built)
                .padding(.horizontal, Theme.Spacing.l).padding(.top, Theme.Spacing.xs).padding(.bottom, Theme.Spacing.m)
            Divider()
            editor
            Divider()
            footer(built, isComplete: problems.isEmpty)
        }
        .frame(minWidth: 780, minHeight: 560)
    }


    private var parts: some View {
        List(shownParts, selection: $part) { part in
            RulePartRow(part: part, draft: draft)
                .tag(part)
        }
        .listStyle(.sidebar).scrollContentBackground(.hidden)
        .onChange(of: shownParts, initial: true) { _, shown in
            if shown.contains(.routing) { routingShown = true }
            if let part, !shown.contains(part) { self.part = .action }
        }
        .frame(width: 216)
        .accessibilityLabel(tr("Parts of the rule"))
    }

    private var shownParts: [RulePart] { RulePart.shown(for: draft, features: model.features, keepsRouting: routingShown) }

    @ViewBuilder private var fields: some View {
        switch part.flatMap({ shownParts.contains($0) ? $0 : nil }) ?? .action {
        case .action: RuleActionFields(draft: $draft)
        case .application: RuleApplicationFields(draft: $draft)
        case .connection: RuleConnectionFields(draft: $draft)
        case .location: RuleLocationFields(draft: $draft)
        case .routing: RuleRoutingFields(draft: $draft)
        case .time: RuleTimeFields(draft: $draft)
        case .details: RuleDetailFields(draft: $draft, profileChanges: $profileChanges)
        }
    }


    private func problems(_ built: Result<Rule, DraftErrors>) -> [String] {
        switch built {
        case .success(let rule): model.validate(rule)
        case .failure(let errors): errors.messages
        }
    }

    private func list(_ problems: [String]) -> some View {
        RuleProblemList(problems: problems)
            .frame(maxWidth: .infinity, alignment: .leading)
            .alertCard(tint: Theme.denied)
            .padding(.horizontal, Theme.Spacing.l).padding(.bottom, Theme.Spacing.m)
            .accessibilityElement(children: .contain)
            .accessibilityLabel(tr("Problems"))
    }


    private func footer(_ built: Result<Rule, DraftErrors>, isComplete: Bool) -> some View {
        let commitTitle = request.isNew ? tr("Create Rule") : tr("Save")
        return HStack {
            Button(tr("Preview Impact"), systemImage: "chart.bar.xaxis") { previewedRule = try? built.get() }
                .disabled(!isComplete)
                .help(tr("Show which connections of the last \(ImpactPreview.days) days this rule would decide differently, before saving"))
            Spacer(minLength: nil)
            Button(tr("Cancel"), role: .cancel, action: model.dismissRuleEditor)
                .keyboardShortcut(.cancelAction)
            Button(commitTitle) { save(built) }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(!isComplete)
        }
        .controlSize(.large)
        .padding(Theme.Spacing.m)
        .sheet(item: $previewedRule) { rule in
            ImpactPreviewSheet(title: request.isNew ? tr("Impact of this new rule") : tr("Impact of this change")) {
                await model.previewImpact(of: rule, profileChanges: profileChanges)
            }
        }
    }

    private func save(_ built: Result<Rule, DraftErrors>) {
        guard var rule = try? built.get(), model.validate(rule).isEmpty else { return }
        if !request.isNew, let stored = model.rule(id: rule.id) {
            (rule.matchCount, rule.lastMatchedAt) = (stored.matchCount, stored.lastMatchedAt)
            let movedGroup = stored.groupID != rule.groupID
            if movedGroup { rule.sortOrder = (model.rules.lazy.filter { $0.groupID == rule.groupID }.map(\.sortOrder).max() ?? -1) + 1 }
        }
        var answered = request
        answered.rule = rule
        guard model.commitRuleEditor(answered) else { return }
        for (profile, isOn) in profileChanges { model.setGroup(rule.groupID, enabled: isOn, in: profile) }
    }
}

private struct RuleProblemList: View {
    let problems: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            ForEach(problems, id: \.self) { problem in
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.denied).accessibilityHidden(true)
                    Text(problem).fixedSize(horizontal: false, vertical: true)
                }
                .font(.callout)
            }
        }
    }
}
