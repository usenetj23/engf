import SwiftUI
import ENGFCore

struct SeparatorHeader: Hashable {
    var separator: RuleSeparator
    var count: Int
    var ruleCount: Int
}

extension RuleRow {
    static func sectioned(_ rows: [RuleRow], separators: [RuleSeparator], byApplication: Bool, collapsedApps: Set<String>,
                          searching: Bool, filtered: Bool, appOrder: [String] = [],
                          split: [UUID: String] = [:]) -> [RuleRow] {
        func arranged(_ members: [RuleRow], prefix: String) -> [RuleRow] {
            guard byApplication else { return members }
            return grouped(byApplication: members, collapsed: searching ? [] : collapsedApps, keyPrefix: prefix, order: appOrder, split: split)
        }
        let holder = { (row: RuleRow) in (row.isBlocklist ? separators.holder(of: row.id) : separators.holder(for: row.rule))?.id }
        func section(_ separator: RuleSeparator) -> [RuleRow] {
            let members = rows.filter { holder($0) == separator.id }
            if members.isEmpty, searching || filtered { return [] }
            let title = header(separator, count: members.count, ruleCount: members.filter { !$0.isBlocklist }.count)
            guard searching || !separator.isCollapsed else { return [title] }
            return [title] + arranged(members, prefix: "\(separator.id.uuidString)/").map { row in
                var row = row
                row.separatorID = separator.id
                row.separatorColor = separator.color
                return row
            }
        }
        return separators.filter { !$0.isAtBottom }.flatMap(section)
            + arranged(rows.filter { holder($0) == nil }, prefix: "")
            + separators.filter(\.isAtBottom).flatMap(section)
    }

    static func header(_ separator: RuleSeparator, count: Int, ruleCount: Int) -> RuleRow {
        let rule = Rule(id: separator.id, action: .allow, condition: RuleCondition(), createdAt: .distantPast, groupID: separator.id)
        return RuleRow(rule: rule, groupName: "", groupColor: separator.color, groupIsEnabled: true, appName: separator.name,
                       serverText: "", portText: "", lifetimeText: "", suggestion: nil,
                       separator: SeparatorHeader(separator: separator, count: count, ruleCount: ruleCount))
    }

    var movableIDs: [UUID] {
        if separator != nil { return [] }
        return group?.hiddenIDs ?? [id]
    }
}

enum SeparatorPrompt: Identifiable {
    case new(members: [UUID])
    case rename(RuleSeparator)

    var id: String {
        switch self {
        case .new: "new"
        case .rename(let s): s.id.uuidString
        }
    }
}

extension RulesScreen {
    var offersSeparators: Bool { model.effectiveRulesScope == .all }
    var showsSeparators: Bool { offersSeparators && !model.ruleSeparators.isEmpty }

    func toggleSeparator(_ separator: RuleSeparator) {
        var next = separator
        next.isCollapsed.toggle()
        model.updateSeparator(next)
    }

    func beginSeparatorPrompt(_ prompt: SeparatorPrompt) {
        if case .rename(let s) = prompt { separatorName = s.name } else { separatorName = "" }
        separatorPrompt = prompt
    }

    func commitSeparatorPrompt(_ prompt: SeparatorPrompt) {
        let name = separatorName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        switch prompt {
        case .new(let members):
            guard members.isEmpty || model.permitsChange(by: .user) else { return }
            let used = Set(model.ruleSeparators.map(\.color))
            let color = GroupColor.allCases.first { !used.contains($0) } ?? .gray
            model.assign(members, toSeparator: model.addSeparator(name: name, color: color).id, by: .app)
        case .rename(let s):
            guard var current = model.ruleSeparators.first(where: { $0.id == s.id }) else { return }
            current.name = name
            model.updateSeparator(current)
        }
    }

    @ViewBuilder
    func separatorMenu(for ids: Set<UUID>, rows: [RuleRow]) -> some View {
        let picked = rows.filter { ids.contains($0.id) }
        if let header = picked.compactMap(\.separator).first {
            let s = header.separator
            Button(tr("Rename…"), systemImage: "pencil") { beginSeparatorPrompt(.rename(s)) }
            Menu(tr("Color"), systemImage: "paintpalette") {
                Picker(tr("Color"), selection: Binding(get: { s.color }, set: { color in
                    var next = s
                    next.color = color
                    model.updateSeparator(next)
                })) {
                    ForEach(GroupColor.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline)
            }
            if s.automatic == nil {
                Menu(tr("Rule Groups"), systemImage: "folder") {
                    ForEach(model.groups) { group in
                        Toggle(group.title, isOn: Binding(get: { s.heldGroups.contains(group.id) },
                                                         set: { model.assignGroups([group.id], toSeparator: $0 ? s.id : nil) }))
                    }
                }
            }
            Toggle(tr("Active"), isOn: Binding(get: { s.isActive }, set: { model.setSeparator(s.id, active: $0) }))
            if !model.schedules.isEmpty || s.scheduleID != nil {
                Menu(tr("Schedule"), systemImage: "clock") {
                    SchedulePicker(title: tr("Schedule"), selection: Binding(get: { s.scheduleID },
                                                                          set: { model.setSchedule($0, ofSeparator: s.id) }))
                        .pickerStyle(.inline)
                }
            }
            if model.isTopToBottom {
                Toggle(tr("Keep at Bottom"), systemImage: "arrow.down.to.line",
                       isOn: Binding(get: { s.keepsAtBottom == true }, set: { model.setSeparator(s.id, keptAtBottom: $0) }))
            } else {
                Button(tr("Move Up"), systemImage: "arrow.up") { model.moveSeparator(s.id, by: -1) }
                    .disabled(model.separatorSlots.first == s.id)
                Button(tr("Move Down"), systemImage: "arrow.down") { model.moveSeparator(s.id, by: 1) }
                    .disabled(model.separatorSlots.last == s.id)
                Button(tr("Move to Top"), systemImage: "arrow.up.to.line") { model.moveSeparatorToEnd(s.id, bottom: false) }
                    .disabled(model.separatorSlots.first == s.id)
                Button(tr("Move to Bottom"), systemImage: "arrow.down.to.line") { model.moveSeparatorToEnd(s.id, bottom: true) }
                    .disabled(model.separatorSlots.last == s.id)
            }
            Divider()
            Button(tr("Remove Separator"), systemImage: "minus.circle") { model.deleteSeparator(s.id) }
        } else if offersSeparators {
            let movable = picked.flatMap(\.movableIDs).filter { !model.isHeldByState($0) }
            if !movable.isEmpty {
                Divider()
                Menu(tr("Move to Separator"), systemImage: "rectangle.split.1x2") {
                    ForEach(model.ruleSeparators.filter { $0.automatic == nil }) { s in
                        Button(s.name) { model.assign(movable, toSeparator: s.id) }
                    }
                    Divider()
                    Button(tr("New Separator…")) { beginSeparatorPrompt(.new(members: movable)) }
                    if picked.contains(where: { $0.separatorID != nil }) {
                        Button(tr("No Separator")) { model.assign(movable, toSeparator: nil) }
                    }
                }
            }
        }
    }

    func setAllCollapsed(_ collapsed: Bool) {
        if offersSeparators { model.setSeparatorsCollapsed(collapsed) }
        guard collapsed else { return collapsedApps = [] }
        if let order = model.evaluationOrder {
            let rows = RuleRow.inOrder(model.ruleRows(suggestions: [:]), order: order, separators: offersSeparators ? model.ruleSeparators : [],
                                       searching: true, filtered: false, byApplication: true)
            return collapsedApps = Set(rows.compactMap { $0.group.flatMap { $0.isSingle ? nil : $0.key } })
        }
        let sections = offersSeparators ? model.ruleSeparators : []
        collapsedApps = Set(model.rules.map { rule in
            let prefix = sections.holder(for: rule).map { "\($0.id.uuidString)/" } ?? ""
            return prefix + blockKey(of: rule)
        })
    }

    func drop(_ payloads: [String], onto s: RuleSeparator) -> Bool {
        var ids = RuleDrag.ids(from: payloads)
        if let added = model.automaticSeparator(draggedAs: ids) { ids = [added] }
        if let moved = ids.first(where: { id in model.ruleSeparators.contains { $0.id == id } }) {
            if let order = model.evaluationOrder {
                model.moveSeparatorBlock(moved, before: order.first { model.section($0) == s.id })
                return true
            }
            model.moveSeparator(moved, before: s.id)
            return true
        }
        model.assignGroups(ids, toSeparator: s.id)
        model.assign(ids.filter { model.group(id: $0) == nil }, toSeparator: s.id)
        return !ids.isEmpty
    }

    private func placeSeparator(_ moved: UUID, at offset: Int, rows: [RuleRow]) {
        guard offset < rows.count else { return model.moveSeparatorToEnd(moved, bottom: true) }
        if let other = rows[offset].separator?.separator.id ?? rows[offset].separatorID {
            return model.moveSeparator(moved, before: other)
        }
        let start = rows.firstIndex { $0.separator == nil && $0.separatorID == nil }
        model.moveSeparator(moved, before: nil, afterRules: offset != start)
    }

    func dropOnList(at offset: Int, payloads: [String], rows: [RuleRow]) {
        if model.isTopToBottom { return dropInOrder(at: offset, payloads: payloads, rows: rows) }
        if offersSeparators, let added = model.automaticSeparator(draggedAs: RuleDrag.ids(from: payloads)) {
            return placeSeparator(added, at: offset, rows: rows)
        }
        let isBlock = RuleDrag.isBlock(payloads)
        guard showsSeparators else {
            if moveApplication(of: RuleDrag.ids(from: payloads), to: offset, rows: rows) { return }
            if !isBlock { dropOnTable(at: offset, payloads: payloads, rows: rows) }
            return
        }
        let ids = RuleDrag.ids(from: payloads)
        guard !ids.isEmpty else { return }
        if moveApplication(of: ids, to: offset, rows: rows) { return }
        let isPlain = { (row: RuleRow) in row.separator == nil && row.separatorID == nil }
        if let moved = ids.first(where: { id in model.ruleSeparators.contains { $0.id == id } }) {
            return placeSeparator(moved, at: offset, rows: rows)
        }
        let above = offset > 0 && offset <= rows.count ? rows[offset - 1] : nil
        let target = above?.separator?.separator.id ?? above?.separatorID
        if ids.contains(where: { model.group(id: $0) != nil }) { return model.assignGroups(ids, toSeparator: target) }
        let current = Set(ids.map { id in (model.rule(id: id).map { model.ruleSeparators.holder(for: $0) } ?? model.ruleSeparators.holder(of: id))?.id })
        if current != [target] {
            model.assign(ids, toSeparator: target)
        } else if target == nil, !isBlock {
            dropOnTable(at: rows.prefix(offset).filter(isPlain).count, payloads: payloads, rows: rows.filter(isPlain))
        }
    }
}
