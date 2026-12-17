import SwiftUI
import ENGFCore

struct RulesScreen: View {
    @Environment(AppModel.self) var model

    @State var actionFilter: ActionFilter = .all
    @State var quickFilter: QuickFilter = .none
    @State var sortOrder: [KeyPathComparator<RuleRow>] = []
    @State var selection: Set<UUID> = []
    @State var showInspector = true
    @AppStorage("engf.rules.groupByApp") var groupByApp = true
    @AppStorage("engf.rules.collapsedApps") private var collapsedAppsJSON = ""

    @AppStorage("engf.rules.appOrder") var appOrderJSON = ""
    @AppStorage("engf.rules.splitRows") var splitRowsJSON = ""
    @AppStorage("engf.rules.dismissedVPNs") var dismissedVPNsText = ""

    var collapsedApps: Set<String> {
        get { Set((try? JSONDecoder().decode([String].self, from: Data(collapsedAppsJSON.utf8))) ?? []) }
        nonmutating set {
            collapsedAppsJSON = (try? JSONEncoder().encode(newValue.sorted())).map { String(decoding: $0, as: UTF8.self) } ?? ""
        }
    }

    @AppStorage("engf.rules.recentChangesMode") private var recentChangesModeRaw = "added"

    var recentChangesMode: RecentChangesMode { RecentChangesMode(rawValue: recentChangesModeRaw) ?? .added }
    @State var pendingDelete: DeleteRequest?
    @State var bulkEdit: BulkEditRequest?
    @State var pendingImport: PendingImport?
    @State private var pasteRequest: PasteRequest?
    @State private var showSimulator = false
    @State private var pastedImport: PendingImport?
    @State var importResult: String?
    @State var separatorPrompt: SeparatorPrompt?
    @State var separatorName = ""
    @State var scrollTarget: UUID?
    @State private var revealed: OutlineReveal<UUID>?
    @State var topToBottomChange: Int?

    struct DeleteRequest: Identifiable {
        let id = UUID()
        var ids: [UUID]
    }

    struct PendingImport: Identifiable {
        let id = UUID()
        var data: Data
        var fileName: String
        var ruleCount: Int
        var groupCount: Int
        var blocklistCount: Int = 0
        var ruleFile: RuleFileImport.Result?
    }

    var searchQuery: String { model.searchText.trimmingCharacters(in: .whitespacesAndNewlines) }

    var canReorder: Bool { sortOrder.isEmpty && actionFilter == .all && quickFilter == .none && searchQuery.isEmpty }

    var isGrouped: Bool { sortOrder.isEmpty && (model.isTopToBottom || groupByApp || showsSeparators) }

    func displayedRows(from all: [RuleRow]) -> [RuleRow] {
        var rows = all
        if case .group(let id) = model.effectiveRulesScope {
            rows = rows.filter { $0.rule.groupID == id }
        } else if case .smart(let list) = model.effectiveRulesScope {
            let now = Date()
            rows = rows.filter { list.matches($0, now: now, changes: recentChangesMode) }
        } else if quickFilter == .none && (actionFilter == .all || actionFilter.accepts(.deny)) {
            rows.insert(contentsOf: model.blocklistRuleRows(), at: 0)
        }
        if actionFilter != .all { rows = rows.filter { actionFilter.accepts($0.rule.action) } }
        switch quickFilter {
        case .none: break
        case .suggestions: rows = rows.filter { $0.suggestion != nil }
        case .disabled: rows = rows.filter { $0.isInert }
        case .temporary: rows = rows.filter { $0.rule.lifetime != .forever }
        case .priority: rows = rows.filter { $0.rule.isPriority }
        case .unapproved: rows = rows.filter { $0.rule.isUnapproved }
        }
        let query = searchQuery
        if !query.isEmpty { rows = rows.filter { $0.matches(search: query, in: model.ruleSearchScope) } }
        if let order = model.evaluationOrder {
            if !sortOrder.isEmpty {
                return RuleRow.inOrder(rows, order: order, separators: [], searching: !query.isEmpty,
                                       filtered: actionFilter != .all || quickFilter != .none, byApplication: false,
                                       collapsedApps: [], places: model.separatorPlaces)
                    .filter { $0.separator == nil }.sorted(using: sortOrder)
            }
            return RuleRow.inOrder(rows, order: order, separators: offersSeparators ? model.ruleSeparators : [],
                                   searching: !query.isEmpty, filtered: actionFilter != .all || quickFilter != .none,
                                   byApplication: groupByApp, collapsedApps: collapsedApps, places: model.separatorPlaces)
        }
        if !sortOrder.isEmpty { rows.sort(using: sortOrder) }
        if isGrouped {
            if showsSeparators {
                rows = RuleRow.sectioned(rows, separators: model.ruleSeparators, byApplication: groupByApp, collapsedApps: collapsedApps,
                                         searching: !query.isEmpty, filtered: actionFilter != .all || quickFilter != .none, appOrder: appOrder, split: splitRows)
            } else {
                rows = RuleRow.grouped(byApplication: rows, collapsed: query.isEmpty ? collapsedApps : [], order: appOrder, split: splitRows)
            }
        }
        return rows
    }

    var followsStatistics: Bool {
        sortOrder.contains { $0.keyPath == \RuleRow.matchCount || $0.keyPath == \RuleRow.lastMatchedSort }
    }

    var body: some View {
        let suggestions = model.suggestionKinds
        let unapprovedCount = model.rules.filter(\.isUnapproved).count
        VStack(spacing: 0) {
            denyAllBanner
            suggestionBanner(suggestions)
            unapprovedBanner(unapprovedCount: unapprovedCount)
            vpnBanner
            monitorBanner
            RulesList(screen: self, selection: $selection, sortOrder: $sortOrder, reveal: revealed)
                .task(id: scrollTarget) {
                    guard let id = scrollTarget else { return }
                    try? await Task.sleep(for: .milliseconds(150))
                    guard !Task.isCancelled else { return }
                    revealed = OutlineReveal(id: id, request: (revealed?.request ?? 0) + 1)
                    scrollTarget = nil
                }
        }
        .columnInspector(isPresented: $showInspector, width: InspectorWidth(max: 440)) {
            inspectorContent(suggestions: suggestions)
        }
        .navigationTitle(Route.rules.title)
        .toolbar { toolbarContent(suggestionCount: suggestions.count, unapprovedCount: unapprovedCount) }
        .background { keyboardShortcuts }
        .confirmationDialog(deleteTitle(pendingDelete), isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                            titleVisibility: .visible, presenting: pendingDelete) { request in
            Button(request.ids.count == 1 ? "Delete Rule" : "Delete \(request.ids.count) Rules", role: .destructive) { performDelete(request) }
            Button("Cancel", role: .cancel) {}
        } message: { request in
            Text(deleteMessage(request))
        }
        .confirmationDialog("Import “\(pendingImport?.fileName ?? "")”?",
                            isPresented: Binding(get: { pendingImport != nil }, set: { if !$0 { pendingImport = nil } }),
                            titleVisibility: .visible, presenting: pendingImport) { item in
            if item.ruleFile != nil {
                Button("Import") { runImport(item, mode: .merge) }
            } else {
                Button("Merge with Existing Rules") { runImport(item, mode: .merge) }
                Button("Replace All Rules", role: .destructive) { runImport(item, mode: .replace) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { item in
            if item.ruleFile != nil {
                Text("Rule file: \(item.ruleCount) \(item.ruleCount == 1 ? "rule" : "rules") in one group"
                     + (item.blocklistCount > 0 ? ", plus \(item.blocklistCount) \(item.blocklistCount == 1 ? "blocklist" : "blocklists") distilled from its list rules" : "")
                     + ". Rules you already have are skipped.")
            } else {
                Text("The file has \(item.ruleCount) \(item.ruleCount == 1 ? "rule" : "rules") in \(item.groupCount) \(item.groupCount == 1 ? "group" : "groups"). Merging keeps your rules and adds the ones you don’t have yet. Replacing deletes every current rule and group first, and takes the file’s separators and rule evaluation.")
            }
        }
        .alert(separatorPrompt.map { if case .new = $0 { "New Separator" } else { "Rename Separator" } } ?? "",
               isPresented: Binding(get: { separatorPrompt != nil }, set: { if !$0 { separatorPrompt = nil } }), presenting: separatorPrompt) { prompt in
            TextField("Name", text: $separatorName)
            Button("OK") { commitSeparatorPrompt(prompt) }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Switch to Top to Bottom?",
                            isPresented: Binding(get: { topToBottomChange != nil }, set: { if !$0 { topToBottomChange = nil } }),
                            titleVisibility: .visible, presenting: topToBottomChange) { _ in
            Button("Switch") { model.setTopToBottom(true) }
            Button("Cancel", role: .cancel) {}
        } message: { changed in
            Text("The first rule from the top that matches will decide. Recorded connections that would be decided differently: \(changed) of \(model.connections.count).")
        }
        .alert("Import Finished", isPresented: Binding(get: { importResult != nil }, set: { if !$0 { importResult = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(importResult ?? "") }
        .sheet(item: $bulkEdit) { BulkEditSheet(ids: $0.ids).environment(model) }
        .sheet(isPresented: $showSimulator) { RuleSimulatorSheet().environment(model) }
        .sheet(item: $pasteRequest, onDismiss: { pendingImport = pastedImport; pastedImport = nil }) { request in
            PasteRulesSheet(anchor: request.anchor) { added in
                if let first = added.first { reveal(first.id) }
            } onImport: { data, content in
                switch content {
                case .archive(let archive):
                    pastedImport = PendingImport(data: data, fileName: "Pasted rules", ruleCount: archive.rules.count,
                                                 groupCount: archive.groups.count)
                case .ruleFile(let file):
                    pastedImport = PendingImport(data: data, fileName: "Pasted rules", ruleCount: file.rules.count,
                                                 groupCount: 1, blocklistCount: file.blocklists.filter { !$0.entries.isEmpty }.count,
                                                 ruleFile: file)
                case .short:
                    break
                }
            }
            .environment(model)
        }
        .onChange(of: selection) { _, new in
            let single = new.count == 1 ? new.first : nil
            if model.selectedRuleID != single { model.selectedRuleID = single }
        }
        .onChange(of: model.selectedRuleID) { _, id in
            if let id, selection != [id] { reveal(id) }
        }
        .onChange(of: model.rules.count) {
            let live = selection.filter { model.rule(id: $0) != nil }
            if live != selection { selection = live }
        }
        .onAppear { if let id = model.selectedRuleID, model.rule(id: id) != nil { reveal(id) } }
    }

    func openTidyUp() {
        model.openWindow(id: AppModel.tidyUpWindowID)
    }

    @ViewBuilder
    var denyAllBanner: some View {
        if let rule = model.rule(id: model.denyAllRuleID) {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "bell.slash.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                Text("“\(model.ruleTitle(rule))” denies every connection that no other rule matches, so Alert mode never asks about a new connection.")
                    .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                Button("Show Rule") {
                    model.selectedRuleID = rule.id
                    showInspector = true
                }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    @ViewBuilder
    func suggestionBanner(_ suggestions: [UUID: RuleSuggestionKind]) -> some View {
        if !suggestions.isEmpty {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                Text(suggestionSummary(suggestions)).font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                Button("Review…") { openTidyUp() }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    @ViewBuilder
    func unapprovedBanner(unapprovedCount: Int) -> some View {
        if unapprovedCount > 0 {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "hand.raised.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                Text("\(unapprovedCount) \(unapprovedCount == 1 ? "rule was" : "rules were") created from an alert answer and await your review. They still apply until you approve or delete them.")
                    .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                Button("Approve All") { model.approveAllUnapproved() }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    @ViewBuilder
    var vpnBanner: some View {
        if let vpn = model.vpnServersWithoutRules.first(where: { !dismissedVPNs.contains($0.server) }) {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "network.badge.shield.half.filled").foregroundStyle(Theme.accent).accessibilityHidden(true)
                Text("No rule lets the VPN “\(vpn.name)” reach \(vpn.server) (UDP \(vpn.ports.map(String.init).joined(separator: ", "))).")
                    .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                Button("Not Now") { dismissedVPNsText = (dismissedVPNs + [vpn.server]).joined(separator: "\n") }
                Button("Add Rules") { model.addRules(for: vpn) }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    private var dismissedVPNs: [String] { dismissedVPNsText.split(separator: "\n").map(String.init) }

    @ViewBuilder
    var monitorBanner: some View {
        if model.monitorOnly {
            HStack(spacing: Theme.Spacing.m) {
                Image(systemName: "eye.fill").foregroundStyle(Theme.accent).accessibilityHidden(true)
                Text("Monitoring mode (IDS): rules are evaluated and matched, but no connection is blocked. Use the Allow control on a connection in the Network Monitor to make a rule for it.")
                    .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }

    func suggestionSummary(_ suggestions: [UUID: RuleSuggestionKind]) -> String {
        let parts = [RuleSuggestionKind.redundant, .appMissing, .unused].compactMap { kind -> String? in
            let n = suggestions.values.filter { $0 == kind }.count
            guard n > 0 else { return nil }
            return kind == .redundant ? "\(n) redundant \(n == 1 ? "rule" : "rules")" : "\(n) \(n == 1 ? "rule" : "rules") \(kind.pluralSummary)"
        }
        let n = suggestions.count
        return "\(n) \(n == 1 ? "suggestion" : "suggestions"): " + parts.joined(separator: ", ") + ". Nothing changes until you decide."
    }

    @ToolbarContentBuilder
    func toolbarContent(suggestionCount: Int, unapprovedCount: Int) -> some ToolbarContent {
        ToolbarItem {
            Picker("Show", selection: $actionFilter) {
                ForEach(ActionFilter.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .help("Show rules by action")
        }
        ToolbarItem {
            Menu {
                Picker("Filter", selection: $quickFilter) {
                    ForEach(QuickFilter.allCases) { Label($0.title, systemImage: $0.symbolName).tag($0) }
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
                Label("Filter", systemImage: quickFilter == .none ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
            }
            .help("Filter, sort and group rules")
        }
        ToolbarItemGroup {
            CollapseButton(screen: self, collapses: false)
            CollapseButton(screen: self, collapses: true)
        }
        evaluationToolbar
        ToolbarItem {
            Button { model.setMonitorOnly(!model.monitorOnly, by: .user) } label: {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: model.monitorOnly ? "eye.fill" : "eye")
                    Text("Monitoring")
                }
                .foregroundStyle(model.monitorOnly ? Theme.accent : Color.secondary)
            }
            .help(model.monitorOnly
                  ? "Monitoring mode (IDS) is on: rules are matched and counted, but nothing is blocked. Click to protect again."
                  : "Monitoring mode (IDS): evaluate and count rule matches without blocking anything; pair it with a Catch-All rule to see what would go through")
            .accessibilityLabel(model.monitorOnly ? "Monitoring mode, on" : "Turn on monitoring mode")
        }
        ToolbarItem {
            Button { openTidyUp() } label: {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "wand.and.sparkles")
                    Text("Tidy Up")
                    if suggestionCount > 0 {
                        Text("\(suggestionCount)").font(.caption2.weight(.semibold)).tabularNumbers().foregroundStyle(.white)
                            .padding(.horizontal, 5).padding(.vertical, 1).background(Theme.attention, in: Capsule())
                    }
                }
            }
            .help("Review suggestions to tidy up your rules")
            .accessibilityLabel(suggestionCount > 0 ? "Tidy Up, \(suggestionCount) suggestions" : "Tidy Up")
        }
        if unapprovedCount > 0 {
            ToolbarItem {
                Button { model.approveAllUnapproved() } label: {
                    HStack(spacing: Theme.Spacing.xs) {
                        Image(systemName: "hand.raised")
                        Text("Approve All")
                        Text("\(unapprovedCount)").font(.caption2.weight(.semibold)).tabularNumbers().foregroundStyle(.white)
                            .padding(.horizontal, 5).padding(.vertical, 1).background(Theme.attention, in: Capsule())
                    }
                }
                .help("Approve every rule created from an alert answer")
                .accessibilityLabel("Approve All, \(unapprovedCount) unapproved rules")
            }
        }
        RecentChangesToolbar(mode: $recentChangesModeRaw)
        ToolbarItem {
            Menu {
                Button(model.undoRuleTitle.map { "Undo \($0)" } ?? "Undo", systemImage: "arrow.uturn.backward") { model.undoRuleChange() }
                    .disabled(model.undoRuleTitle == nil)
                    .help("Take back the last change to rules and groups")
                Button(model.redoRuleTitle.map { "Redo \($0)" } ?? "Redo", systemImage: "arrow.uturn.forward") { model.redoRuleChange() }
                    .disabled(model.redoRuleTitle == nil)
                Divider()
                Button("Import Rules…", systemImage: "square.and.arrow.down") { chooseImport() }
                    .help("Add rules from a file")
                Button("Paste Rules…", systemImage: "doc.on.clipboard") {
                    pasteRequest = PasteRequest(anchor: selection.count == 1 ? selection.first : nil)
                }
                .help("Add rules from JSON text")
                Button("Export Rules…", systemImage: "square.and.arrow.up") { exportRules() }.disabled(model.rules.isEmpty)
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
        trailingToolbar
    }

    @ToolbarContentBuilder
    private var trailingToolbar: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            Button {
                model.presentNewRuleEditor()
                model.newRuleAnchor = selection.count == 1 ? selection.first : nil
            } label: { Label("New Rule", systemImage: "plus") }
                .help("New rule (⌘N)")
        }
        ToolbarItem {
            Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                .help(showInspector ? "Hide the rule details" : "Show the rule details")
        }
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

    var keyboardShortcuts: some View {
        ZStack {
            Button("Duplicate Rule") { duplicate(selection) }.keyboardShortcut("d", modifiers: .command)
            Button(selection.count > 1 ? "Edit Rules" : "Edit Rule") { edit(selection) }.keyboardShortcut("e", modifiers: .command)
        }
        .disabled(selection.isEmpty)
        .opacity(0).frame(width: 0, height: 0).allowsHitTesting(false).accessibilityHidden(true)
    }
}

private struct RulesList: View {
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


private struct CollapseButton: View {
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

private struct SeparatorItems: View {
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

private struct RecentChangesToolbar: ToolbarContent {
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

#Preview("Rules") {
    RulesScreen().environment(AppModel.preview).frame(width: 1100, height: 700)
}

private struct PasteRequest: Identifiable {
    let id = UUID()
    let anchor: UUID?
}
