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
        OutlineTable(rows: vm.tableGroups, children: \.servers, opens: \.isGroup,
                     columns: MonitorColumns(model: model, firstColumnTitle: vm.firstColumnTitle, now: vm.now).all,
                     expanded: model.monitorExpanded, setExpanded: vm.setExpanded, selection: selection.asSet(), sortOrder: $vm.sortOrder,
                     layout: layout, fitRequest: vm.fitRequest, accessibilityLabel: "Connections",
                     menu: { NSHostingMenu(rootView: MonitorListMenu(vm: vm, row: $0).environment(model)) },
                     open: { row in if row.isGroup { vm.setExpanded(row.id, !vm.isExpanded(row.id)) } else { showInspector = true } },
                     perform: perform)
            .overlay { if let reason = vm.emptyReason { MonitorEmptyView(reason: reason, vm: vm) } }
            .onHover { vm.pointer($0, over: .list) }
            .onChange(of: storedColumns, initial: true) { showColumns() }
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
        Binding(
            get: { model.selectedConnectionID ?? vm.selectedGroupID },
            set: { id in
                if let id, vm.rowsByID[id]?.isGroup == true {
                    vm.selectedGroupID = id
                    model.selectedConnectionID = nil
                } else {
                    vm.selectedGroupID = nil
                    model.selectedConnectionID = id
                }
            })
    }
}


private struct MonitorRowMenu: View {
    @ViewBuilder private func hideItem(for app: AppIdentity) -> some View {
        if model.isHidden(app) {
            Button("Show Connections of \(app.name)", systemImage: "eye") { model.showConnections(of: app.id) }
        } else {
            Button("Hide Connections of \(app.name)…", systemImage: "eye.slash") { vm.pendingHide = app }
        }
    }

    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    let row: MonitorRow

    private func filterMenu(for c: Connection) -> some View {
        Menu("Add Filter", systemImage: "line.3.horizontal.decrease.circle") {
            ForEach([MonitorCondition.Operator.equals, .notEquals]) { op in
                Section(op == .equals ? "Show only" : "Hide") {
                    ForEach(MonitorCondition.Field.allCases) { field in
                        if let item = MonitorCondition.value(of: field, in: c) {
                            Button("\(field.title) \(op.title) \(item.display)") { model.addMonitorCondition(field, op, value: item.value) }
                        }
                    }
                }
            }
            Divider()
            Button("Other…") { model.monitorConditionEditor = MonitorCondition() }
        }
    }

    var body: some View {
        if let c = row.connection {
            Button("Allow", systemImage: "checkmark.circle") { decide(.allow, c) }
                .disabled(!row.isUndecided && !c.isDenied)
            Button("Deny", systemImage: "minus.circle") { decide(.deny, c) }
                .disabled(!row.isUndecided && c.isDenied)
            TemporaryConnectionMenu(model: model, connection: c)
            Divider()
            if let rule = model.decidingRule(for: c) {
                Button("Go to Rule", systemImage: "arrow.right.circle") { model.showRule(rule.id) }
            }
            if c.direction == .incoming {
                Menu("Block Address", systemImage: "hand.raised") {
                    Button("For 24 Hours") { model.blockAddress(c.endpoint.ip, for: 86_400) }
                    Button("Permanently") { model.blockAddress(c.endpoint.ip, for: nil) }
                }
            }
            Button("Create Rule…", systemImage: "plus.rectangle.on.rectangle") { model.presentNewRuleEditor(for: c) }
            Button("Show Related", systemImage: "magnifyingglass") { model.showInMonitor(c) }
            filterMenu(for: c)
            ViewScopeItems(app: c.app, country: c.endpoint.geo)
            Divider()
            Button("Copy Address", systemImage: "doc.on.doc") { copy(c.endpoint.ip) }
            if let host = c.endpoint.host { Button("Copy Host Name") { copy(host) } }
            Button("Export PCAP (flow metadata)…", systemImage: "doc.text.magnifyingglass") { PCAPExport.run(for: c, in: model) }
            Button("Capture Live Packets (60 s)…", systemImage: "antenna.radiowaves.left.and.right") { PCAPExport.captureLive(for: c, in: model) }
            Button("Capture All Traffic of \(c.app.name) (60 s)…", systemImage: "waveform") { PCAPExport.captureApplication(c.app, in: model) }
            if model.aiConfigured {
                Divider()
                Button("Explain with AI", systemImage: "sparkles") {
                    model.selectedConnectionID = c.id
                    model.askAIAbout(connection: c, id: c.id)
                }
            }
            Divider()
            Button("Remove from History…", systemImage: "trash", role: .destructive) { vm.pendingRemoval = [c] }
            hideItem(for: c.app)
        } else if let socket = row.listening {
            Button("New Rule for This App…", systemImage: "plus") { model.presentNewRuleEditor(forApp: socket.app) }
            Button("Copy Address", systemImage: "doc.on.doc") { copy(row.title) }
        } else {
            if let app = row.app {
                Button("Allow All Connections…", systemImage: "checkmark.circle") { vm.appDecision = AppDecisionRequest(app: app, action: .allow) }
                Button("Deny All Connections…", systemImage: "minus.circle") { vm.appDecision = AppDecisionRequest(app: app, action: .deny) }
                Button("New Rule for This App…", systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
                Menu("Deny Temporarily", systemImage: "timer") { TemporaryAppDenyItems(model: model, app: app) }
                Divider()
            }
            if case let shown = row.servers.compactMap(\.connection), !shown.isEmpty {
                Button("Remove from History…", systemImage: "trash", role: .destructive) { vm.pendingRemoval = shown }
                if let app = row.app { hideItem(for: app) }
                Divider()
            }
            ViewScopeItems(app: row.app, countryCode: row.countryCode.flatMap { $0 == "??" ? nil : $0 }, countryName: row.countryCode == nil ? nil : row.title)
            Divider()
            Button(vm.isExpanded(row.id) ? "Collapse" : "Expand", systemImage: vm.isExpanded(row.id) ? "chevron.up" : "chevron.down") {
                vm.setExpanded(row.id, !vm.isExpanded(row.id))
            }
            if row.countryCode != "??" {
                Button("Show Related", systemImage: "magnifyingglass") { model.searchText = row.title }
            }
            groupFilterMenu
            Button("Copy Name") { copy(row.title) }
        }
    }

    @ViewBuilder private var groupFilterMenu: some View {
        let target: (field: MonitorCondition.Field, show: MonitorCondition.Operator, hide: MonitorCondition.Operator, value: String)? = {
            switch row.grouping {
            case .flat, .network, .helper: nil
            case .direction: row.servers.first?.connection.map { (.direction, .equals, .notEquals, $0.direction.rawValue) }
            case .apps: row.app.map { (.application, .equals, .notEquals, $0.name) }
            case .domains: (.host, .endsWith, .notContains, row.title)
            case .countries: row.countryCode.flatMap { $0 == "??" ? nil : (.country, .equals, .notEquals, $0) }
            }
        }()
        if let target {
            Menu("Add Filter", systemImage: "line.3.horizontal.decrease.circle") {
                Button("Show only \(row.title)") { model.addMonitorCondition(target.field, target.show, value: target.value) }
                Button("Hide \(row.title)") { model.addMonitorCondition(target.field, target.hide, value: target.value) }
            }
        }
    }

    private func decide(_ action: RuleAction, _ c: Connection) {
        if row.isUndecided { model.decideUndecided(action, for: c) } else { model.setDecision(action, for: c) }
    }

    private func copy(_ string: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(string, forType: .string)
    }
}


private struct MonitorEmptyView: View {
    @Environment(AppModel.self) private var model
    let reason: MonitorEmptyReason
    let vm: MonitorViewModel

    var body: some View {
        switch reason {
        case .noConnections:
            ContentUnavailableView {
                Label("No Connections Yet", systemImage: "waveform.path.ecg")
            } description: {
                Text("Connections appear here as apps use the network.")
                if case .active = model.status {} else { Text(model.status.text) }
            }
        case .outOfRange(let range):
            ContentUnavailableView {
                Label("No Connections in This Range", systemImage: "clock.arrow.circlepath")
            } description: {
                Text("Nothing used the network in the \(range.title.lowercased()).")
            } actions: {
                if let wider = TrafficRange.monitorRanges.first(where: { $0.duration > range.duration }) {
                    Button("Show \(wider.title)") { model.monitorRange = wider }
                }
            }
        case .noSearchResults(let term):
            ContentUnavailableView.search(text: term)
        case .focusedOnSeparator(let name):
            ContentUnavailableView {
                Label("No Connections for \(name)", systemImage: "binoculars")
            } description: {
                Text("No rule in this separator has decided a connection in this range.")
            } actions: {
                Button("Show All Connections") { model.monitorFocusSeparator = nil }
            }
        case .focusedOnRule(let title):
            ContentUnavailableView {
                Label("No Connections", systemImage: "binoculars")
            } description: {
                Text("\(title) has not decided a connection in this range.")
            } actions: {
                Button("Show All Connections") { model.monitorFocusRule = nil }
            }
        case .focusedOnApp(let ref):
            ContentUnavailableView {
                Label("No Connections for \(AppDisplayName.resolve(ref))", systemImage: "binoculars")
            } description: {
                Text("\(AppDisplayName.resolve(ref)) has not used the network in this range.")
            } actions: {
                Button("Show All Apps") { model.monitorFocusApp = nil }
            }
        case .viewScope(let summary):
            ContentUnavailableView {
                Label("No Matching Connections", systemImage: "viewfinder.circle")
            } description: {
                Text("Nothing matches \(summary) in this range.")
            } actions: {
                Button("Clear Filter") { model.clearViewScope() }
            }
        case .filtered:
            ContentUnavailableView {
                Label("No Matching Connections", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                Text("No connections match the current filters.")
            } actions: {
                Button("Reset Filters") { model.monitorFilter = MonitorFilter() }
            }
        }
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
        Button("Expand All", systemImage: "rectangle.expand.vertical") { vm.setAllExpanded(true) }
            .disabled(!vm.hasGroups || vm.offersCollapseAll)
        Button("Collapse All", systemImage: "rectangle.compress.vertical") { vm.setAllExpanded(false) }
            .disabled(!vm.hasGroups || !vm.groups.contains { vm.isExpanded($0.id) })
        Button("Size Columns to Fit", systemImage: "arrow.left.and.right") { vm.fitRequest += 1 }
        Button("Reset Sort Order", systemImage: "arrow.up.arrow.down") { vm.sortOrder = MonitorViewModel.defaultSortOrder }
            .disabled(vm.sortOrder == MonitorViewModel.defaultSortOrder)
    }
}
