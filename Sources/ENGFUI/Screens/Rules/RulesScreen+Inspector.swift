import ENGFCore
import SwiftUI

struct RuleInspector: View {
    let picked: [Rule]
    let suggestions: [UUID: RuleSuggestionKind]
    let screen: RulesScreen

    var body: some View {
        switch picked.count {
        case 0:
            ContentUnavailableView {
                Label(tr("No Rule Selected"), systemImage: "sidebar.trailing")
            } description: {
                Text(tr("Select a rule to see how it works and how it is evaluated."))
            }
        case 1:
            RuleDetail(rule: picked[0], suggestion: suggestions[picked[0].id], screen: screen)
        default:
            RuleSelectionSummary(rules: picked, screen: screen)
        }
    }
}

struct RuleSelectionSummary: View {
    @Environment(AppModel.self) private var model
    let rules: [Rule]
    let screen: RulesScreen

    private var ids: Set<UUID> { Set(rules.map(\.id)) }

    private var tally: [(title: String, value: String)] {
        [RuleAction.allow, .deny, .ask].map { action in (action.title, String(rules.count { $0.action == action })) }
            + [(tr("Turned off"), String(rules.count { !$0.isEnabled })),
               (tr("Matches"), Formatting.count(rules.map(\.matchCount).reduce(0, +)))]
    }

    var body: some View {
        Form {
            Section {
                Text(tr("\(rules.count) rules selected")).font(.headline)
                ForEach(tally, id: \.title) { LabeledContent($0.title, value: $0.value) }
            }
            .tabularNumbers()
            Section(tr("Actions")) {
                HStack {
                    Button(tr("Turn On")) { screen.setEnabled(ids, true) }.disabled(!rules.contains { !$0.isEnabled })
                    Button(tr("Turn Off")) { screen.setEnabled(ids, false) }.disabled(!rules.contains(where: \.isEnabled))
                }
                Menu(tr("Move to Group")) {
                    ForEach(model.groups) { target in
                        let allThere = rules.allSatisfy { $0.groupID == target.id }
                        Button(target.name) { screen.moveRules(rules.map(\.id), to: target) }.disabled(allThere)
                    }
                }
                Button(tr("Duplicate")) { screen.duplicate(ids) }
                Button(tr("Delete…"), role: .destructive) { screen.requestDelete(ids) }
            }
        }
        .formStyle(.grouped)
    }
}
