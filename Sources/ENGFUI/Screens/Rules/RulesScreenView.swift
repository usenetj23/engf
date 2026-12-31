import ENGFCore
import SwiftUI

struct RulesScreen: View {
    @Environment(AppModel.self) var model
    @State var actionFilter = ActionFilter.all
    @State var quickFilter = QuickFilter.none
    @State var sortOrder = [KeyPathComparator<RuleRow>]()
    @State var selection = Set<UUID>()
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

    @AppStorage("engf.rules.recentChangesMode") var recentChangesModeRaw = "added"

    var recentChangesMode: RecentChangesMode { RecentChangesMode(rawValue: recentChangesModeRaw) ?? .added }
    @State var pendingDelete: DeleteRequest?
    @State var bulkEdit: BulkEditRequest?
    @State var pendingImport: PendingImport?
    @State var pasteRequest: PasteRequest?
    @State var showSimulator = false
    @State var showSubscribe = false
    @State private var pastedImport: PendingImport?
    @State var importResult: String?
    @State var separatorPrompt: SeparatorPrompt?
    @State var separatorName = ""
    @State var scrollTarget: UUID?
    @State private var revealed: OutlineReveal<UUID>?
    @State var topToBottomChange: Int?

    struct DeleteRequest: Identifiable {
        let id = UUID()
        let ids: [UUID]
    }

    var searchQuery: String {
        model.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var canReorder: Bool { sortOrder.isEmpty && actionFilter == .all && quickFilter == .none && searchQuery.isEmpty }

    var isGrouped: Bool { sortOrder.isEmpty && (model.isTopToBottom || groupByApp || showsSeparators) }

    func displayedRows(from all: [RuleRow]) -> [RuleRow] {
        arranged(narrowed(all))
    }

    private var isFiltered: Bool { actionFilter != .all || quickFilter != .none }

    private func narrowed(_ all: [RuleRow]) -> [RuleRow] {
        var kept: [RuleRow]
        switch model.effectiveRulesScope {
        case .group(let id):
            kept = all.filter { $0.rule.groupID == id }
        case .smart(let list):
            let now = Date()
            kept = all.filter { list.matches($0, now: now, changes: recentChangesMode) }
        case .all:
            kept = all
            if quickFilter == .none && actionFilter.accepts(.deny) { kept.insert(contentsOf: model.blocklistRuleRows(), at: 0) }
        }
        if isFiltered { kept = kept.filter { actionFilter.accepts($0.rule.action) && quickFilter.keeps($0) } }
        guard !searchQuery.isEmpty else { return kept }
        return kept.filter { $0.matches(search: searchQuery, in: model.ruleSearchScope) }
    }

    private func arranged(_ rows: [RuleRow]) -> [RuleRow] {
        let isSearching = !searchQuery.isEmpty
        if let order = model.evaluationOrder {
            if !sortOrder.isEmpty {
                return RuleRow.inOrder(rows, order: order, separators: [], searching: isSearching, filtered: isFiltered,
                                       byApplication: false, collapsedApps: [], places: model.separatorPlaces)
                    .filter { $0.separator == nil }.sorted(using: sortOrder)
            }
            return RuleRow.inOrder(rows, order: order, separators: offersSeparators ? model.ruleSeparators : [],
                                   searching: isSearching, filtered: isFiltered,
                                   byApplication: groupByApp, collapsedApps: collapsedApps, places: model.separatorPlaces)
        }
        let sorted = sortOrder.isEmpty ? rows : rows.sorted(using: sortOrder)
        guard isGrouped else { return sorted }
        if showsSeparators {
            return RuleRow.sectioned(sorted, separators: model.ruleSeparators, byApplication: groupByApp, collapsedApps: collapsedApps,
                                     searching: isSearching, filtered: isFiltered, appOrder: appOrder, split: splitRows)
        }
        return RuleRow.grouped(byApplication: sorted, collapsed: isSearching ? [] : collapsedApps, order: appOrder, split: splitRows)
    }

    var followsStatistics: Bool {
        sortOrder.contains { $0.keyPath == \RuleRow.matchCount || $0.keyPath == \RuleRow.lastMatchedSort }
    }

    var body: some View {
        askingQuestions(page)
            .sheet(item: $bulkEdit) { BulkEditSheet(ids: $0.ids).environment(model) }
            .sheet(isPresented: $showSimulator) { RuleSimulatorSheet().environment(model) }
            .sheet(isPresented: $showSubscribe) { RuleGroupSubscribeSheet(group: nil).environment(model) }
            .sheet(item: $pasteRequest, onDismiss: { pendingImport = pastedImport; pastedImport = nil }) { request in
                PasteRulesSheet(anchor: request.anchor, describes: request.describes) { added in
                    if let first = added.first { reveal(first.id) }
                } onImport: { data, content in
                    switch content {
                    case .archive(let archive): pastedImport = .archive(archive, data: data, named: tr("Pasted rules"))
                    case .ruleFile(let file): pastedImport = .ruleFile(file, data: data, named: tr("Pasted rules"))
                    case .short: break
                    }
                }
                .environment(model)
            }
            .onChange(of: selection) { _, picked in publishSelection(picked) }
            .onChange(of: model.selectedRuleID) { _, id in
                guard let id, selection != [id] else { return }
                reveal(id)
            }
            .onChange(of: model.rules.count) { pruneSelection() }
            .onAppear {
                if let id = model.selectedRuleID { reveal(id) }
            }
    }

    private var page: some View {
        let suggestions = model.suggestionKinds
        let unapprovedCount = model.rules.filter(\.isUnapproved).count
        return VStack(spacing: 0) {
            banners(suggestions: suggestions, unapprovedCount: unapprovedCount)
            RulesList(screen: self, selection: $selection, sortOrder: $sortOrder, reveal: revealed)
                .task(id: scrollTarget) {
                    guard let id = scrollTarget else { return }
                    try? await Task.sleep(for: .milliseconds(150))
                    guard !Task.isCancelled else { return }
                    revealed = OutlineReveal(id: id, request: (revealed?.request ?? 0) + 1)
                    scrollTarget = nil
                }
        }
        .columnInspector(isPresented: $showInspector) { RuleInspector(picked: orderedRules(selection), suggestions: suggestions, screen: self) }
        .navigationTitle(Route.rules.title)
        .toolbar { toolbarContent(suggestionCount: suggestions.count, unapprovedCount: unapprovedCount) }
        .background { keyboardShortcuts }
    }

    private func publishSelection(_ picked: Set<UUID>) {
        let only = picked.count == 1 ? picked.first : nil
        guard model.selectedRuleID != only else { return }
        model.selectedRuleID = only
    }

    private func pruneSelection() {
        let kept = selection.filter { model.rule(id: $0) != nil }
        if kept.count != selection.count { selection = kept }
    }

    func openTidyUp() {
        model.openWindow(id: AppModel.tidyUpWindowID)
    }

    var keyboardShortcuts: some View {
        ZStack {
            Button(tr("Duplicate Rule"), action: { duplicate(selection) }).keyboardShortcut("d")
            Button(selection.count > 1 ? tr("Edit Rules") : tr("Edit Rule"), action: { edit(selection) }).keyboardShortcut("e")
        }
        .disabled(selection.isEmpty)
        .frame(width: 0, height: 0)
        .opacity(0)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

#Preview("Rules") {
    RulesScreen()
        .environment(AppModel.preview)
        .frame(width: 1100, height: 700)
}

struct PasteRequest: Identifiable {
    let id = UUID()
    let anchor: UUID?
    var describes = false
}
