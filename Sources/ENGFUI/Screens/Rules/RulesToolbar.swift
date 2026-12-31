import ENGFCore
import SwiftUI

extension RulesScreen {
    @ToolbarContentBuilder
    func toolbarContent(suggestionCount: Int, unapprovedCount: Int) -> some ToolbarContent {
        ToolbarItem { ActionFilterControl(filter: $actionFilter) }
        ToolbarItem { filterMenu }
        ToolbarItemGroup {
            CollapseButton(screen: self, collapses: false)
            CollapseButton(screen: self, collapses: true)
        }
        evaluationToolbar
        ToolbarItem { monitoringButton }
        ToolbarItem {
            Button(action: openTidyUp) {
                ToolbarLabel(symbol: "wand.and.sparkles", title: tr("Tidy Up"), count: suggestionCount)
            }
            .help(tr("Review suggestions to tidy up your rules"))
            .accessibilityLabel(suggestionCount == 0 ? tr("Tidy Up") : tr("Tidy Up, \(suggestionCount) suggestions"))
        }
        if unapprovedCount > 0 {
            ToolbarItem {
                Button { model.approveAllUnapproved() } label: {
                    ToolbarLabel(symbol: "hand.raised", title: tr("Approve All"), count: unapprovedCount)
                }
                .help(tr("Approve every rule created from an alert answer"))
                .accessibilityLabel(tr("Approve All, \(unapprovedCount) unapproved rules"))
            }
        }
        RecentChangesToolbar(mode: $recentChangesModeRaw)
        listItems
    }

    @ToolbarContentBuilder
    private var listItems: some ToolbarContent {
        ToolbarItem { moreMenu }
        ToolbarItem(placement: .primaryAction) { newRuleButton }
        ToolbarItem { inspectorButton }
    }

    private var monitoringButton: some View {
        let isOn = model.monitorOnly
        return Button { model.setMonitorOnly(!isOn, by: .user) } label: {
            ToolbarLabel(symbol: isOn ? "eye.fill" : "eye", title: tr("Monitoring"))
                .foregroundStyle(isOn ? Theme.accent : Color.secondary)
        }
        .help(isOn
              ? tr("Monitoring mode (IDS) is on: rules are matched and counted, but nothing is blocked. Click to protect again.")
              : tr("Monitoring mode (IDS): evaluate and count rule matches without blocking anything; pair it with a Catch-All rule to see what would go through"))
        .accessibilityLabel(isOn ? tr("Monitoring mode, on") : tr("Turn on monitoring mode"))
    }

    private var filterMenu: some View {
        Menu {
            Picker(tr("Filter"), selection: $quickFilter) {
                ForEach(QuickFilter.allCases) { filter in Label(filter.title, systemImage: filter.symbolName).tag(filter) }
            }
            .pickerStyle(.inline)
            Divider()
            Toggle(tr("Group by Application"), isOn: $groupByApp)
            Menu(tr("Sort by Column"), systemImage: "arrow.up.arrow.down") {
                Button(tr("Application")) { sortOrder = [KeyPathComparator(\RuleRow.appName)] }
                Button(tr("Server")) { sortOrder = [KeyPathComparator(\RuleRow.serverText)] }
                Button(tr("Port")) { sortOrder = [KeyPathComparator(\RuleRow.portText)] }
                Button(tr("Matches")) { sortOrder = [KeyPathComparator(\RuleRow.matchCount, order: .reverse)] }
                Button(tr("Last Match")) { sortOrder = [KeyPathComparator(\RuleRow.lastMatchedSort, order: .reverse)] }
                Button(tr("Added##column")) { sortOrder = [KeyPathComparator(\RuleRow.addedSort, order: .reverse)] }
            }
            Button(tr("Manual Order")) { sortOrder = [] }
                .disabled(sortOrder.isEmpty)
        } label: {
            let symbol = "line.3.horizontal.decrease.circle"
            Label(tr("Filter"), systemImage: quickFilter == .none ? symbol : symbol + ".fill")
        }
        .help(tr("Filter, sort and group rules"))
    }

    private var moreMenu: some View {
        Menu {
            Button(model.undoRuleTitle.map { tr("Undo \($0)") } ?? tr("Undo"), systemImage: "arrow.uturn.backward") { model.undoRuleChange() }
                .disabled(model.undoRuleTitle == nil)
                .help(tr("Take back the last change to rules and groups"))
            Button(model.redoRuleTitle.map { tr("Redo \($0)") } ?? tr("Redo"), systemImage: "arrow.uturn.forward") { model.redoRuleChange() }
                .disabled(model.redoRuleTitle == nil)
            Divider()
            Button(tr("Import Rules…"), systemImage: "square.and.arrow.down", action: chooseImport)
                .help(tr("Add rules from a file"))
            Button(tr("Subscribe to Rules…"), systemImage: "link") { showSubscribe = true }
                .help(tr("Follow a rule file (.lsrules) on the web"))
            Button(tr("Paste Rules…"), systemImage: "doc.on.clipboard") {
                pasteRequest = PasteRequest(anchor: selection.count == 1 ? selection.first : nil)
            }
            .help(tr("Add rules from JSON text"))
            if model.aiConfigured {
                Button(tr("Describe Rules…"), systemImage: "sparkles") {
                    pasteRequest = PasteRequest(anchor: selection.count == 1 ? selection.first : nil, describes: true)
                }
                .help(tr("Your AI model writes rules from a description, and you check them"))
            }
            Button(tr("Export Rules…"), systemImage: "square.and.arrow.up") { exportRules() }
                .disabled(model.rules.isEmpty)
                .help(tr("Save your rules to a file"))
            Divider()
            SeparatorItems(screen: self)
            Divider()
            Button(tr("Test a Connection…"), systemImage: "checkmark.shield") { showSimulator = true }
                .help(tr("See what the rules would do with a connection, without making it"))
            Button(tr("Add Catch-All Rule"), systemImage: "stop.circle") {
                if let r = model.addCatchAllRule() { reveal(r.id) }
            }
        } label: {
            Label(tr("Import, Export and Rules"), systemImage: "ellipsis.circle")
        }
        .help(tr("Import or export rules, add a catch-all deny rule"))
    }

    private var newRuleButton: some View {
        Button {
            model.presentNewRuleEditor()
            model.newRuleAnchor = selection.count == 1 ? selection.first : nil
        } label: {
            Label(tr("New Rule"), systemImage: "plus")
        }
        .help(tr("New rule (⌘N)"))
    }

    private var inspectorButton: some View {
        Button(action: { showInspector.toggle() }, label: { Label(tr("Inspector"), systemImage: "sidebar.trailing") })
            .help(showInspector ? tr("Hide the rule details") : tr("Show the rule details"))
    }

    @ToolbarContentBuilder
    private var evaluationToolbar: some ToolbarContent {
        ToolbarItemGroup {
            Menu {
                Picker(tr("Rule Evaluation"), selection: Binding(get: { model.isTopToBottom }, set: { on in
                    if on { topToBottomChange = model.connectionsChangedByTopToBottom() } else { model.setTopToBottom(false) }
                })) {
                    Text(tr("By Precedence")).tag(false)
                    Text(tr("Top to Bottom")).tag(true)
                }
                .pickerStyle(.inline)
            } label: {
                Label(tr("Rule Evaluation"), systemImage: model.isTopToBottom ? "list.number" : "scale.3d")
            }
            .help(model.isTopToBottom ? tr("Rule Evaluation: Top to Bottom") : tr("Rule Evaluation: By Precedence"))
            if model.isTopToBottom {
                Button { model.undoOrderChange() } label: { Label(tr("Undo Move"), systemImage: "arrow.uturn.backward") }
                    .keyboardShortcut("z", modifiers: .command)
                    .help(tr("Undo Move (⌘Z)"))
                    .disabled(!model.canUndoOrderChange)
            }
        }
    }
}

private struct ActionFilterControl: View {
    @Binding var filter: ActionFilter

    var body: some View {
        Picker(tr("Show"), selection: $filter) {
            ForEach(ActionFilter.allCases) { Text($0.title).tag($0) }
        }
        .help(tr("Show rules by action"))
        .pickerStyle(.segmented)
    }
}

private struct ToolbarLabel: View {
    let symbol: String
    let title: String
    var count = 0

    var body: some View {
        HStack(spacing: Theme.Spacing.xs) {
            Image(systemName: symbol)
            Text(title)
            if count > 0 {
                Text(Formatting.count(count))
                    .font(.caption2.weight(.semibold))
                    .tabularNumbers()
                    .foregroundStyle(.white)
                    .padding(EdgeInsets(top: Theme.Spacing.badgeY, leading: Theme.Spacing.badgeX, bottom: Theme.Spacing.badgeY, trailing: Theme.Spacing.badgeX))
                    .background(Theme.attention, in: Capsule())
            }
        }
    }
}
