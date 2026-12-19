import ENGFCore
import SwiftUI

struct RulesList: View {
    @Environment(AppModel.self) private var model
    let screen: RulesScreen
    @Binding var selection: Set<UUID>
    @Binding var sortOrder: [KeyPathComparator<RuleRow>]
    let reveal: OutlineReveal<UUID>?

    var body: some View {
        let _ = screen.followsStatistics ? model.statisticsRevision : 0
        let _ = model.clockMinute
        let suggestions = model.suggestionKinds
        let allRows = model.ruleRows(suggestions: suggestions)
        let rows = screen.displayedRows(from: allRows)
        let hiddenInSeparators = rows.reduce(0) { total, row in
            guard let header = row.separator, header.separator.isCollapsed, screen.searchQuery.isEmpty else { return total }
            return total + header.ruleCount
        }
        let shownRules = rows.reduce(hiddenInSeparators) { $0 + ($1.isBlocklist || $1.separator != nil ? 0 : $1.group?.hidden ?? 1) }
        RulesTable(screen: screen, rows: rows, allCount: allRows.count, selection: $selection, sortOrder: $sortOrder, reveal: reveal)
            .navigationSubtitle(subtitle(shown: shownRules, total: allRows.count, suggestionCount: suggestions.count))
    }

    private func subtitle(shown: Int, total: Int, suggestionCount: Int) -> String {
        var s = shown == total ? "\(total) \(total == 1 ? "rule" : "rules")" : "\(shown) shown of \(total)"
        if suggestionCount > 0 { s += ", \(suggestionCount) \(suggestionCount == 1 ? "suggestion" : "suggestions")" }
        return s
    }
}


struct CollapseButton: View {
    let screen: RulesScreen
    let collapses: Bool

    private var title: String { collapses ? "Collapse All" : "Expand All" }

    var body: some View {
        Button { screen.setAllCollapsed(collapses) } label: {
            Label(title, systemImage: collapses ? "rectangle.compress.vertical" : "rectangle.expand.vertical")
        }
        .help(title)
        .disabled(!screen.isGrouped)
    }
}

struct SeparatorItems: View {
    let screen: RulesScreen

    var body: some View {
        Button("New Separator…", systemImage: "rectangle.split.1x2") { screen.beginSeparatorPrompt(.new(members: [])) }
            .disabled(!screen.offersSeparators)
            .help("Add a named, colored section to All Rules")
        ForEach(RuleSeparator.Automatic.allCases, id: \.self) { kind in
            Button("Add \(kind.title) Section", systemImage: kind == .temporary ? "hourglass" : "questionmark.square.dashed") {
                screen.model.addAutomaticSeparator(kind)
            }
            .disabled(!screen.offersSeparators || screen.model.ruleSeparators.contains { $0.automatic == kind })
        }
    }
}

struct RecentChangesToolbar: ToolbarContent {
    @Environment(AppModel.self) private var model
    @Binding var mode: String

    var body: some ToolbarContent {
        if case .smart(.recentChanges) = model.effectiveRulesScope {
            ToolbarItem {
                Picker("Recent changes view", selection: $mode) {
                    ForEach(RecentChangesMode.allCases) { mode in
                        Text(mode.title).tag(mode.rawValue)
                    }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help("Show rules added recently, or rules whose definition changed recently")
            }
        }
    }
}
