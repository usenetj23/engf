import ENGFCore
import SwiftUI

extension RulesScreen {
    @ViewBuilder
    func emptyState(allCount: Int) -> some View {
        let scoped = model.effectiveRulesScope != .all
        let filtered = actionFilter != .all || quickFilter != .none
        if allCount == 0 {
            emptyList("No Rules Yet", symbol: "list.bullet.rectangle",
                      "Rules you create, or approve when eNGF asks about a connection, appear here.") {
                Button("New Rule", action: { model.presentNewRuleEditor() })
                    .buttonStyle(.borderedProminent)
                Button("Import Rules…", action: chooseImport)
            }
        } else if !searchQuery.isEmpty {
            ContentUnavailableView.search(text: searchQuery)
        } else if case .smart(let list) = model.effectiveRulesScope, list.needsFilter, !model.status.isFiltering {
            emptyList(unfilteredTitle, symbol: list.symbolName, "Without a running filter, connections are not matched to rules.") {
                Button("Show All Rules") { model.rulesScope = .all }
            }
        } else {
            emptyList("No Matching Rules", symbol: "line.3.horizontal.decrease.circle",
                      scoped ? "No rule in this \(scopeNoun) matches the current filter." : "No rule matches the current filter.") {
                if filtered {
                    Button("Clear Filters", action: clearFilters)
                }
                if scoped { Button("Show All Rules") { model.rulesScope = .all } }
                if scoped && !filtered { Button("New Rule") { model.presentNewRuleEditor() } }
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
        case .monitoringOnly: "Not Available While Only Monitoring"
        case .off: "Not Available While the Filter Is Off"
        case .active, .unavailable: "Not Available Without the Filter"
        }
    }

    private var scopeNoun: String {
        if case .smart = model.effectiveRulesScope { return "list" }
        return "group"
    }
}
