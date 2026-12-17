import ENGFCore
import SwiftUI

struct RuleEditorForm: View {
    @Environment(AppModel.self) private var model
    let request: RuleEditorRequest
    @State private var draft: RuleDraft
    @State private var part: RulePart?
    @State private var profileChanges: [UUID: Bool] = [:]
    @State private var previewedRule: Rule?

    init(request: RuleEditorRequest, part: RulePart = .action) {
        self.request = request
        _part = State(initialValue: part)
        _draft = State(initialValue: RuleDraft(rule: request.rule))
    }

    var body: some View {
        let built = draft.build(now: Date())
        let problems = problems(built)
        VStack(spacing: 0) {
            RuleHeadline(draft: draft, built: built)
                .padding(.horizontal, Theme.Spacing.l).padding(.top, Theme.Spacing.xs).padding(.bottom, Theme.Spacing.m)
            Divider()
            HStack(spacing: 0) {
                parts
                Divider()
                VStack(spacing: 0) {
                    Form { fields }
                        .formStyle(.grouped).scrollContentBackground(.hidden)
                    if !problems.isEmpty { list(problems) }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            Divider()
            buttons(built, isComplete: problems.isEmpty)
        }
        .frame(minWidth: 780, minHeight: 560)
    }


    private var parts: some View {
        List(RulePart.shown(for: draft), selection: $part) { part in
            RulePartRow(part: part, draft: draft)
                .tag(part)
        }
        .listStyle(.sidebar).scrollContentBackground(.hidden)
        .frame(width: 216)
        .accessibilityLabel("Parts of the rule")
    }

    @ViewBuilder private var fields: some View {
        switch part ?? .action {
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
        case .failure(let errors): errors.messages
        case .success(let rule): model.validate(rule)
        }
    }

    private func list(_ problems: [String]) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            ForEach(problems, id: \.self) { problem in
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.denied).accessibilityHidden(true)
                    Text(problem).fixedSize(horizontal: false, vertical: true)
                }
                .font(.callout)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .alertCard(tint: Theme.denied)
        .padding(.horizontal, Theme.Spacing.l).padding(.bottom, Theme.Spacing.m)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Problems")
    }


    private func buttons(_ built: Result<Rule, DraftErrors>, isComplete: Bool) -> some View {
        HStack {
            Button("Preview Impact", systemImage: "chart.bar.xaxis") { previewedRule = try? built.get() }
                .disabled(!isComplete)
                .help("Show which connections of the last \(ImpactPreview.days) days this rule would decide differently, before saving")
            Spacer()
            Button("Cancel", role: .cancel) { model.dismissRuleEditor() }.keyboardShortcut(.cancelAction)
            Button(request.isNew ? "Create Rule" : "Save") { save(built) }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(!isComplete)
        }
        .controlSize(.large)
        .padding(Theme.Spacing.m)
        .sheet(item: $previewedRule) { rule in
            ImpactPreviewSheet(title: request.isNew ? "Impact of this new rule" : "Impact of this change") {
                await model.previewImpact(of: rule, profileChanges: profileChanges)
            }
        }
    }

    private func save(_ built: Result<Rule, DraftErrors>) {
        guard var rule = try? built.get(), model.validate(rule).isEmpty else { return }
        if !request.isNew, let current = model.rule(id: rule.id) {
            rule.matchCount = current.matchCount
            rule.lastMatchedAt = current.lastMatchedAt
            if current.groupID != rule.groupID {
                rule.sortOrder = (model.rules.lazy.filter { $0.groupID == rule.groupID }.map(\.sortOrder).max() ?? -1) + 1
            }
        }
        for (profile, isOn) in profileChanges { model.setGroup(rule.groupID, enabled: isOn, in: profile) }
        var answered = request
        answered.rule = rule
        model.commitRuleEditor(answered)
    }
}
