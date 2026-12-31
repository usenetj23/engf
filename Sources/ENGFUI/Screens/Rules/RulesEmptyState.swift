import ENGFCore
import SwiftUI

extension RulesScreen {
    @ViewBuilder
    func emptyState(allCount: Int) -> some View {
        let scoped = model.effectiveRulesScope != .all
        let filtered = actionFilter != .all || quickFilter != .none
        if allCount == 0 {
            emptyList(tr("No Rules Yet"), symbol: "list.bullet.rectangle",
                      tr("Rules you create, or approve when eNGF asks about a connection, appear here.")) {
                Button(tr("New Rule"), action: { model.presentNewRuleEditor() })
                    .buttonStyle(.borderedProminent)
                Button(tr("Import Rules…"), action: chooseImport)
            }
        } else if !searchQuery.isEmpty {
            ContentUnavailableView.search(text: searchQuery)
        } else if case .smart(let list) = model.effectiveRulesScope, list.needsFilter, !model.status.isFiltering {
            emptyList(unfilteredTitle, symbol: list.symbolName, tr("Without a running filter, connections are not matched to rules.")) {
                Button(tr("Show All Rules")) { model.rulesScope = .all }
            }
        } else {
            emptyList(tr("No Matching Rules"), symbol: "line.3.horizontal.decrease.circle",
                      noMatchText(scoped: scoped)) {
                if filtered {
                    Button(tr("Clear Filters"), action: clearFilters)
                }
                if scoped { Button(tr("Show All Rules")) { model.rulesScope = .all } }
                if scoped && !filtered { Button(tr("New Rule")) { model.presentNewRuleEditor() } }
            }
        }
    }

    private func emptyList<Actions: View>(_ title: String, symbol: String, _ description: String,
                                          @ViewBuilder actions: () -> Actions) -> some View {
        ContentUnavailableView {
            Label(title, systemImage: symbol)
        } description: {
            Text(description)
        } actions: {
            actions()
        }
    }

    func clearFilters() {
        actionFilter = .all
        quickFilter = .none
    }

    private var unfilteredTitle: String {
        switch model.status {
        case .monitoringOnly: tr("Not Available While Only Monitoring")
        case .off: tr("Not Available While the Filter Is Off")
        case .active, .unavailable: tr("Not Available Without the Filter")
        }
    }

    private func noMatchText(scoped: Bool) -> String {
        guard scoped else { return tr("No rule matches the current filter.") }
        if case .smart = model.effectiveRulesScope { return tr("No rule in this list matches the current filter.") }
        return tr("No rule in this group matches the current filter.")
    }
}
