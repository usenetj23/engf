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
                ToolbarLabel(symbol: "wand.and.sparkles", title: "Tidy Up", count: suggestionCount)
            }
            .help("Review suggestions to tidy up your rules")
            .accessibilityLabel(suggestionCount == 0 ? "Tidy Up" : "Tidy Up, \(suggestionCount) suggestions")
        }
        if unapprovedCount > 0 {
            ToolbarItem {
                Button { model.approveAllUnapproved() } label: {
                    ToolbarLabel(symbol: "hand.raised", title: "Approve All", count: unapprovedCount)
                }
                .help("Approve every rule created from an alert answer")
                .accessibilityLabel("Approve All, \(unapprovedCount) unapproved rules")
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
            ToolbarLabel(symbol: isOn ? "eye.fill" : "eye", title: "Monitoring")
                .foregroundStyle(isOn ? Theme.accent : Color.secondary)
        }
        .help(isOn
              ? "Monitoring mode (IDS) is on: rules are matched and counted, but nothing is blocked. Click to protect again."
              : "Monitoring mode (IDS): evaluate and count rule matches without blocking anything; pair it with a Catch-All rule to see what would go through")
        .accessibilityLabel(isOn ? "Monitoring mode, on" : "Turn on monitoring mode")
    }

    private var filterMenu: some View {
        Menu {
            Picker("Filter", selection: $quickFilter) {
                ForEach(QuickFilter.allCases) { filter in Label(filter.title, systemImage: filter.symbolName).tag(filter) }
            }
            .pickerStyle(.inline)
            Divider()
            Toggle("Group by Application", isOn: $groupByApp)
            Menu("Sort by Column", systemImage: "arrow.up.arrow.down") {
                Button("Application") { sortOrder = [KeyPathComparator(\RuleRow.appName)] }
                Button("Server") { sortOrder = [KeyPathComparator(\RuleRow.serverText)] }
                Button("Port") { sortOrder = [KeyPathComparator(\RuleRow.portText)] }
                Button("Matches") { sortOrder = [KeyPathComparator(\RuleRow.matchCount, order: .reverse)] }
                Button("Last Match") { sortOrder = [KeyPathComparator(\RuleRow.lastMatchedSort, order: .reverse)] }
                Button("Added") { sortOrder = [KeyPathComparator(\RuleRow.addedSort, order: .reverse)] }
            }
            Button("Manual Order") { sortOrder = [] }
                .disabled(sortOrder.isEmpty)
        } label: {
            let symbol = "line.3.horizontal.decrease.circle"
            Label("Filter", systemImage: quickFilter == .none ? symbol : symbol + ".fill")
        }
        .help("Filter, sort and group rules")
    }

    private var moreMenu: some View {
        Menu {
            Button(model.undoRuleTitle.map { "Undo \($0)" } ?? "Undo", systemImage: "arrow.uturn.backward") { model.undoRuleChange() }
                .disabled(model.undoRuleTitle == nil)
                .help("Take back the last change to rules and groups")
            Button(model.redoRuleTitle.map { "Redo \($0)" } ?? "Redo", systemImage: "arrow.uturn.forward") { model.redoRuleChange() }
                .disabled(model.redoRuleTitle == nil)
            Divider()
            Button("Import Rules…", systemImage: "square.and.arrow.down", action: chooseImport)
                .help("Add rules from a file")
            Button("Subscribe to Rules…", systemImage: "link") { showSubscribe = true }
                .help("Follow a rule file (.lsrules) on the web")
            Button("Paste Rules…", systemImage: "doc.on.clipboard") {
                pasteRequest = PasteRequest(anchor: selection.count == 1 ? selection.first : nil)
            }
            .help("Add rules from JSON text")
            if model.aiConfigured {
                Button("Describe Rules…", systemImage: "sparkles") {
                    pasteRequest = PasteRequest(anchor: selection.count == 1 ? selection.first : nil, describes: true)
                }
                .help("Your AI model writes rules from a description, and you check them")
            }
            Button("Export Rules…", systemImage: "square.and.arrow.up") { exportRules() }
                .disabled(model.rules.isEmpty)
                .help("Save your rules to a file")
            Divider()
            SeparatorItems(screen: self)
            Divider()
            Button("Test a Connection…", systemImage: "checkmark.shield") { showSimulator = true }
                .help("See what the rules would do with a connection, without making it")
            Button("Add Catch-All Rule", systemImage: "stop.circle") {
                if let r = model.addCatchAllRule() { reveal(r.id) }
            }
        } label: {
            Label("Import, Export and Rules", systemImage: "ellipsis.circle")
        }
        .help("Import or export rules, add a catch-all deny rule")
    }

    private var newRuleButton: some View {
        Button {
            model.presentNewRuleEditor()
            model.newRuleAnchor = selection.count == 1 ? selection.first : nil
        } label: {
            Label("New Rule", systemImage: "plus")
        }
        .help("New rule (⌘N)")
    }

    private var inspectorButton: some View {
        Button(action: { showInspector.toggle() }, label: { Label("Inspector", systemImage: "sidebar.trailing") })
            .help(showInspector ? "Hide the rule details" : "Show the rule details")
    }

    @ToolbarContentBuilder
    private var evaluationToolbar: some ToolbarContent {
        ToolbarItemGroup {
            Menu {
                Picker("Rule Evaluation", selection: Binding(get: { model.isTopToBottom }, set: { on in
                    if on { topToBottomChange = model.connectionsChangedByTopToBottom() } else { model.setTopToBottom(false) }
                })) {
                    Text("By Precedence").tag(false)
                    Text("Top to Bottom").tag(true)
                }
                .pickerStyle(.inline)
            } label: {
                Label("Rule Evaluation", systemImage: model.isTopToBottom ? "list.number" : "scale.3d")
            }
            .help(model.isTopToBottom ? "Rule Evaluation: Top to Bottom" : "Rule Evaluation: By Precedence")
            if model.isTopToBottom {
                Button { model.undoOrderChange() } label: { Label("Undo Move", systemImage: "arrow.uturn.backward") }
                    .keyboardShortcut("z", modifiers: .command)
                    .help("Undo Move (⌘Z)")
                    .disabled(!model.canUndoOrderChange)
            }
        }
    }
}

private struct ActionFilterControl: View {
    @Binding var filter: ActionFilter

    var body: some View {
        Picker("Show", selection: $filter) {
            ForEach(ActionFilter.allCases) { Text($0.title).tag($0) }
        }
        .help("Show rules by action")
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
                Text("\(count)")
                    .font(.caption2.weight(.semibold))
                    .tabularNumbers()
                    .foregroundStyle(.white)
                    .padding(EdgeInsets(top: Theme.Spacing.badgeY, leading: Theme.Spacing.badgeX, bottom: Theme.Spacing.badgeY, trailing: Theme.Spacing.badgeX))
                    .background(Theme.attention, in: Capsule())
            }
        }
    }
}
