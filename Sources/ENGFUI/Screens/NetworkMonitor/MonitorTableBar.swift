import SwiftUI
import ENGFCore

struct MonitorTableBar: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel

    private var fixedFilters: String {
        var plain = model.monitorFilter
        plain.conditions = []
        return plain == MonitorFilter() ? "" : FilterSummary.text(plain)
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            Image(systemName: "line.3.horizontal.decrease.circle").foregroundStyle(Theme.accent).accessibilityHidden(true)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: Theme.Spacing.xs) {
                    if !fixedFilters.isEmpty { chip(fixedFilters, edit: nil, remove: nil) }
                    ForEach(model.monitorFilter.conditions.filter { !$0.isEmpty }) { condition in
                        chip(condition.summary, edit: { model.monitorConditionEditor = condition },
                             remove: { model.monitorFilter.conditions.removeAll { $0.id == condition.id } })
                    }
                }
            }
            Button(tr("Add Filter"), systemImage: "plus") { model.monitorConditionEditor = MonitorCondition() }
            if model.monitorFilter.isActive || !model.monitorFilter.conditions.isEmpty {
                Button(tr("Reset Filters"), action: resetFilters)
            }
            MonitorExpandButton(vm: vm)
            MonitorColumnsMenu(vm: vm)
        }
        .padding(.horizontal, Theme.Spacing.screen).padding(.vertical, Theme.Spacing.xs)
        .background(.bar)
    }

    private func resetFilters() { model.monitorFilter = MonitorFilter() }

    private func chip(_ text: String, edit: (() -> Void)?, remove: (() -> Void)?) -> some View {
        HStack(spacing: Theme.Spacing.xs) {
            Text(text).font(.callout).lineLimit(1)
            if let edit {
                Button(tr("Change Filter \(text)"), systemImage: "pencil", action: edit).labelStyle(.iconOnly).buttonStyle(.plain).help(tr("Change this filter"))
            }
            if let remove {
                Button(tr("Remove Filter \(text)"), systemImage: "xmark.circle.fill", action: remove).labelStyle(.iconOnly).buttonStyle(.plain).foregroundStyle(.secondary)
                    .help(tr("Remove this filter"))
            }
        }
        .padding(.horizontal, Theme.Spacing.s).padding(.vertical, Theme.Spacing.chipY)
        .background(.quaternary, in: Capsule())
    }
}

private struct MonitorExpandButton: View {
    let vm: MonitorViewModel

    var body: some View {
        let collapse = vm.offersCollapseAll
        Button(collapse ? tr("Collapse All") : tr("Expand All"), systemImage: collapse ? "rectangle.compress.vertical" : "rectangle.expand.vertical") {
            vm.setAllExpanded(!collapse)
        }
        .labelStyle(.iconOnly)
        .disabled(!vm.hasGroups)
        .help(collapse ? tr("Collapse all groups") : tr("Expand all groups"))
    }
}

private struct MonitorColumnsMenu: View {
    let vm: MonitorViewModel

    var body: some View {
        Menu(tr("Columns"), systemImage: "tablecells") {
            Button(tr("Size Columns to Fit")) { vm.fitRequest += 1 }
            Button(tr("Reset Sort Order")) { vm.sortOrder = MonitorViewModel.defaultSortOrder }
                .disabled(vm.sortOrder == MonitorViewModel.defaultSortOrder)
        }
        .labelStyle(.iconOnly)
        .menuIndicator(.hidden)
        .fixedSize()
        .help(tr("Column widths and sort order"))
    }
}

enum CountryFlagText {
    static func emoji(_ code: String) -> String {
        guard code.count == 2 else { return "" }
        return String(code.uppercased().unicodeScalars.compactMap { UnicodeScalar(127_397 + $0.value) }.map(Character.init))
    }
}

enum FilterSummary {
    static func text(_ f: MonitorFilter) -> String {
        var parts: [String] = []
        if f.decision != .all { parts.append(f.decision.title) }
        if f.state != .all { parts.append(f.state.title) }
        if f.liveOnly { parts.append(tr("Live Only")) }
        if f.scope != .all { parts.append(f.scope.title) }
        if f.hidesNetworkExtensions { parts.append(tr("Without Network Extensions")) }
        if f.runBy != .anyone { parts.append(tr("Run by \(f.runBy.title)")) }
        if f.direction != .all { parts.append(f.direction.title) }
        if !f.transports.isEmpty { parts.append(f.transports.map(\.title).sorted().joined(separator: ", ")) }
        for condition in f.conditions where !condition.isEmpty { parts.append(condition.summary) }
        return parts.joined(separator: ", ")
    }
}
