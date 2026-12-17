import SwiftUI
import AppKit
import ENGFCore

enum RuleDrag {
    private static let prefix = "engf.rule:"
    static func payload(_ id: UUID) -> String { payload([id]) }
    static func payload(_ ids: [UUID]) -> String { prefix + ids.map(\.uuidString).joined(separator: ",") }
    static func ids(from payloads: [String]) -> [UUID] {
        payloads.filter { $0.hasPrefix(prefix) }.flatMap { $0.dropFirst(prefix.count).split(separator: ",").compactMap { UUID(uuidString: String($0)) } }
    }
    static func isBlock(_ payloads: [String]) -> Bool { payloads.contains { $0.hasPrefix(prefix) && $0.contains(",") } }
}

struct RulesTable: View {
    @Environment(AppModel.self) private var model
    let screen: RulesScreen
    let rows: [RuleRow]
    let allCount: Int
    @Binding var selection: Set<UUID>
    @Binding var sortOrder: [KeyPathComparator<RuleRow>]
    let reveal: OutlineReveal<UUID>?
    @State private var width: CGFloat = RuleColumns.allShownWidth
    @AppStorage("engf.rules.columnLayout") private var storedColumns = Data()

    private static let style = OutlineStyle(rowHeight: 30, columnSpacing: 9, allowsMultipleSelection: true, autoresizing: .noColumnAutoresizing, fillColumn: "server")

    var body: some View {
        let _ = followNumbers()
        let columns = RuleColumns(model: model, now: Date(), width: width).all
        OutlineTable(rows: rows, children: { _ in [] }, opens: { _ in false }, columns: columns, expanded: [], setExpanded: { _, _ in },
                     selection: $selection, sortOrder: $sortOrder,
                     layout: $storedColumns.columnLayout(),
                     accessibilityLabel: "Rules", style: style, rowBackground: background, reveal: reveal,
                     drag: dragged, drop: OutlineDrop(between: dropBetween, accepts: { $0.separator != nil }, onto: dropOnto),
                     menu: menu, open: open, perform: perform, delete: { screen.requestDelete(selection) })
            .overlay { if rows.isEmpty { screen.emptyState(allCount: allCount) } }
            .onWidthChange { next in
                let tier = RuleColumns.tier(next)
                if tier != width { width = tier }
            }
    }

    private var style: OutlineStyle {
        var style = Self.style
        style.alternatesRows = !screen.isGrouped
        return style
    }

    private func followNumbers() {
        _ = model.cellMinute
        for row in rows where row.separator == nil && !row.isCollapsed {
            let activity = model.activity(of: row.rule)
            _ = (activity.matches, activity.lastMatched, activity.traffic)
        }
    }


    private static let blockRadius: CGFloat = 6

    private func background(_ row: RuleRow) -> OutlineRowBackground? {
        if let header = row.separator {
            return OutlineRowBackground(fill: NSColor(Theme.color(for: header.separator.color)), fillOpacity: 0.3, topRadius: Self.blockRadius, bottomRadius: Self.blockRadius)
        }
        guard let block = row.group else {
            return row.separatorColor.map { OutlineRowBackground(stripe: NSColor(Theme.color(for: $0))) }
        }
        return OutlineRowBackground(fill: block.isShaded ? .labelColor : nil, fillOpacity: 0.07,
                                    topRadius: block.isFirst ? Self.blockRadius : 0, bottomRadius: block.isLast ? Self.blockRadius : 0,
                                    stripe: row.separatorColor.map { NSColor(Theme.color(for: $0)) })
    }


    private func dragged(_ row: RuleRow) -> String? {
        if !screen.isGrouped { return row.isBlocklist ? nil : RuleDrag.payload(row.id) }
        if row.isBlocklist, !screen.showsSeparators, !model.isTopToBottom { return nil }
        return row.group?.hiddenIDs.map { RuleDrag.payload($0) } ?? RuleDrag.payload(row.id)
    }

    private func dropBetween(_ offset: Int, _ payloads: [String]) {
        if screen.isGrouped { screen.dropOnList(at: offset, payloads: payloads, rows: rows) } else { screen.dropOnTable(at: offset, payloads: payloads, rows: rows) }
    }

    private func dropOnto(_ row: RuleRow, _ payloads: [String]) -> Bool {
        row.separator.map { screen.drop(payloads, onto: $0.separator) } ?? false
    }


    private func menu(_ row: RuleRow?) -> NSMenu? {
        row.map { row in
            NSHostingMenu(rootView: RuleListMenu(screen: screen, ids: selection.contains(row.id) ? selection : [row.id], rows: rows).environment(model))
        }
    }

    private func open(_ row: RuleRow) {
        if selection.count > 1, selection.contains(row.id) { return screen.edit(selection) }
        if let header = row.separator {
            screen.toggleSeparator(header.separator)
        } else if row.isBlocklist {
            model.selectedBlocklistID = row.id
            model.navigate(to: .blocklists)
        } else {
            screen.edit([row.id])
        }
    }

    private func perform(_ action: String, _ row: RuleRow) {
        switch RuleColumns.Action(rawValue: action) {
        case .toggle:
            if let header = row.separator { screen.toggleSeparator(header.separator) } else if let key = row.group?.key { screen.toggleBlock(key) }
        case .monitor:
            if let header = row.separator {
                model.showInMonitor(separator: header.separator.id)
            } else if row.group != nil, case .app(let ref) = row.rule.condition.app {
                screen.monitorApp(ref)
            } else {
                model.showInMonitor(rule: row.rule.id)
            }
        case .enable:
            if let separator = row.separator?.separator {
                model.setSeparator(separator.id, active: !separator.isActive)
            } else if row.isBlocklist {
                model.toggleBlocklist(row.id)
            } else {
                model.setRuleEnabled(row.id, !row.rule.isEnabled)
            }
        case nil: break
        }
    }
}

private struct RuleListMenu: View {
    let screen: RulesScreen
    let ids: Set<UUID>
    let rows: [RuleRow]

    var body: some View {
        screen.ruleMenu(for: ids)
        screen.separatorMenu(for: ids, rows: rows)
        screen.orderMenu(for: ids, rows: rows)
        screen.applicationOrderMenu(for: ids, rows: rows)
        screen.splitMenu(for: ids, rows: rows)
    }
}

extension RulesScreen {
    @ViewBuilder
    func emptyState(allCount: Int) -> some View {
        if allCount == 0 {
            ContentUnavailableView {
                Label("No Rules Yet", systemImage: "list.bullet.rectangle")
            } description: {
                Text("Rules you create, or approve when eNGF asks about a connection, appear here.")
            } actions: {
                Button("New Rule") { model.presentNewRuleEditor() }.buttonStyle(.borderedProminent)
                Button("Import Rules…") { chooseImport() }
            }
        } else if !searchQuery.isEmpty {
            ContentUnavailableView.search(text: searchQuery)
        } else if case .smart(let list) = model.effectiveRulesScope, list.needsFilter, !model.status.isFiltering {
            ContentUnavailableView {
                Label("Not Available While Only Monitoring", systemImage: list.symbolName)
            } description: {
                Text("Without a running filter, connections are not matched to rules.")
            } actions: {
                Button("Show All Rules") { model.rulesScope = .all }
            }
        } else {
            ContentUnavailableView {
                Label("No Matching Rules", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text(model.effectiveRulesScope == .all
                     ? "No rule matches the current filter."
                     : "No rule in this \(scopeNoun) matches the current filter.")
            } actions: {
                if actionFilter != .all || quickFilter != .none {
                    Button("Clear Filters") { actionFilter = .all; quickFilter = .none }
                }
                if model.effectiveRulesScope != .all { Button("Show All Rules") { model.rulesScope = .all } }
                if actionFilter == .all && quickFilter == .none && model.effectiveRulesScope != .all { Button("New Rule") { model.presentNewRuleEditor() } }
            }
        }
    }

    private var scopeNoun: String {
        if case .smart = model.effectiveRulesScope { return "list" }
        return "group"
    }
}

struct TimeLeftTag: View {
    let lifetime: RuleLifetime

    var body: some View {
        if case .until = lifetime {
            TimelineView(.periodic(from: .now, by: 30)) { context in
                if let left = lifetime.timeLeft(at: context.date) { TagLabel(left, tone: .info) }
            }
        }
    }
}

struct LiveRuleNumbers<Content: View>: View {
    let rule: Rule
    @ViewBuilder let content: (RuleActivity) -> Content
    @Environment(AppModel.self) private var model

    var body: some View {
        _ = model.cellMinute
        return content(model.activity(of: rule))
    }
}
