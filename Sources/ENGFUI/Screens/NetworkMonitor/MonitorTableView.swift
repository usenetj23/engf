import SwiftUI
import AppKit
import ENGFCore

struct MonitorTable: View {
    @Environment(AppModel.self) var model
    @Bindable var vm: MonitorViewModel
    @Binding var showInspector: Bool
    static let columnsKey = "engf.monitor.columnLayout"
    static let formerColumnsKey = "engf.monitor.columns"
    static let historyColumnID = "history"
    @AppStorage(MonitorTable.columnsKey) private var storedColumns = Data()

    static func layout(from data: Data) -> ColumnLayout {
        ColumnLayout(stored: data) ?? ColumnLayout(swiftUI: UserDefaults.standard.data(forKey: formerColumnsKey) ?? Data())
    }

    private var layout: Binding<ColumnLayout> {
        Binding(get: { Self.layout(from: storedColumns) }, set: { storedColumns = $0.stored })
    }

    var body: some View {
        let _ = model.programMarks
        OutlineTable(rows: vm.tableGroups, children: \.servers, opens: \.isGroup,
                     columns: MonitorColumns(model: model, firstColumnTitle: vm.firstColumnTitle, now: vm.now).all,
                     expanded: model.monitorExpanded, setExpanded: vm.setExpanded, selection: selection.asSet(), sortOrder: $vm.sortOrder,
                     layout: layout, fitRequest: vm.fitRequest, accessibilityLabel: tr("Connections"),
                     menu: { NSHostingMenu(rootView: MonitorListMenu(vm: vm, row: $0).environment(model)) },
                     open: { row in if row.isGroup { vm.setExpanded(row.id, !vm.isExpanded(row.id)) } else { showInspector = true } },
                     perform: perform)
            .overlay {
                if let reason = vm.emptyReason { MonitorEmptyState(reason: reason) }
            }
            .onHover { inside in vm.pointer(inside, over: .list) }
            .onChange(of: storedColumns, initial: true) { showColumns() }
            .programMarks(of: model.monitorGrouping == .apps ? vm.tableGroups.compactMap(\.app) : [])
            .onAppear { showColumns() }
            .onDisappear { model.monitorShowsHistory = false }
    }

    private func showColumns() {
        let shown = Self.layout(from: storedColumns).shown
        model.monitorShowsInterface = shown["interface"] != false
        model.monitorShowsHistory = shown[Self.historyColumnID] == true
    }

    private func perform(_ action: String, on row: MonitorRow) {
        switch action {
        case MonitorColumns.openRule: if let id = row.ruleID { model.showRule(id) }
        case MonitorColumns.allow: if let connection = row.connection { model.decideUndecided(.allow, for: connection) }
        case MonitorColumns.deny: if let connection = row.connection { model.decideUndecided(.deny, for: connection) }
        default: break
        }
    }

    private var selection: Binding<String?> {
        Binding { model.selectedConnectionID ?? vm.selectedGroupID } set: { select($0) }
    }

    private func select(_ id: String?) {
        let isGroup = id.flatMap { vm.rowsByID[$0] }?.isGroup == true
        vm.selectedGroupID = isGroup ? id : nil
        model.selectedConnectionID = isGroup ? nil : id
    }
}

private struct MonitorListMenu: View {
    let vm: MonitorViewModel
    let row: MonitorRow?

    var body: some View {
        if let row { MonitorRowMenu(vm: vm, row: row); Divider() }
        MonitorTableMenu(vm: vm)
    }
}

private struct MonitorTableMenu: View {
    let vm: MonitorViewModel

    var body: some View {
        Button(tr("Expand All"), systemImage: "rectangle.expand.vertical") { vm.setAllExpanded(true) }
            .disabled(!vm.hasGroups || vm.offersCollapseAll)
        Button(tr("Collapse All"), systemImage: "rectangle.compress.vertical") { vm.setAllExpanded(false) }
            .disabled(!vm.hasGroups || !vm.groups.contains { vm.isExpanded($0.id) })
        Button(tr("Size Columns to Fit"), systemImage: "arrow.left.and.right") { vm.fitRequest += 1 }
        Button(tr("Reset Sort Order"), systemImage: "arrow.up.arrow.down") { vm.sortOrder = MonitorViewModel.defaultSortOrder }
            .disabled(vm.sortOrder == MonitorViewModel.defaultSortOrder)
    }
}
