import SwiftUI
import AppKit
import ENGFCore

struct MonitorTable: View {
    @Environment(AppModel.self) var model
    @Bindable var vm: MonitorViewModel
    @Binding var showInspector: Bool
    static let columnsKey = "engf.monitor.columns"
    static let historyColumnID = "history"
    @AppStorage(MonitorTable.columnsKey) private var storedColumns = Data()

    static func customization(from data: Data) -> TableColumnCustomization<MonitorRow> {
        (try? JSONDecoder().decode(TableColumnCustomization<MonitorRow>.self, from: data)) ?? .init()
    }

    private var columns: Binding<TableColumnCustomization<MonitorRow>> {
        Binding(get: { Self.customization(from: storedColumns) },
                set: { storedColumns = (try? JSONEncoder().encode($0)) ?? Data() })
    }

    var body: some View {
        Table(of: MonitorRow.self, selection: selection, sortOrder: $vm.sortOrder, columnCustomization: columns) {
            TableColumn(vm.firstColumnTitle, value: \.title) { row in
                MonitorNameCell(row: row).environment(model)
            }
            .width(min: 160, ideal: 340)
            .customizationID("name")
            .disabledCustomizationBehavior([.visibility, .reorder])
            TableColumn("Rule", value: \.ruleRank) { row in
                MonitorRuleCell(row: row).environment(model)
            }
            .width(min: 44, ideal: 52, max: 60)
            .customizationID("rule")
            ruleIDColumn
            if model.settings.showLocations {
                TableColumn("Location", value: \.location) { row in
                    MonitorLocationCell(row: row).environment(model)
                }
                .width(min: 80, ideal: 140)
                .customizationID("location")
            }
            TableColumn("Port", value: \.port) { row in
                if row.isGroup { Text("") } else {
                    Text(row.portText).foregroundStyle(.secondary).tabularNumbers().lineLimit(1)
                        .help(PortServices.display(UInt16(clamping: row.port)))
                }
            }
            .width(min: 56, ideal: 90)
            .customizationID("port")
            TableColumn("Sent", value: \.sent) { row in
                Text(row.isListeningOnly ? "" : Formatting.bytes(row.sent)).fontWeight(row.isGroup ? .semibold : .regular).tabularNumbers()
            }
            .width(min: 56, ideal: 78)
            .alignment(.numeric)
            .customizationID("sent")
            TableColumn("Received", value: \.received) { row in
                Text(row.isListeningOnly ? "" : Formatting.bytes(row.received)).fontWeight(row.isGroup ? .semibold : .regular).tabularNumbers()
            }
            .width(min: 64, ideal: 84)
            .alignment(.numeric)
            .customizationID("received")
            rateColumns
            TableColumn("Last", value: \.lastSeen) { row in
                MonitorLastCell(row: row, now: vm.now)
            }
            .width(min: 56, ideal: 84)
            .alignment(.trailing)
            .customizationID("last")
            hiddenColumns
        } rows: {
            ForEach(vm.tableGroups) { row in
                if row.isGroup {
                    DisclosureTableRow(row, isExpanded: expansion(row.id)) {
                        ForEach(row.servers) { TableRow($0) }
                    }
                } else {
                    TableRow(row)
                }
            }
        }
        .contextMenu(forSelectionType: String.self) { ids in
            if let id = ids.first, let row = vm.rowsByID[id] { MonitorRowMenu(vm: vm, row: row); Divider() }
            MonitorTableMenu(vm: vm)
        } primaryAction: { ids in
            guard let id = ids.first, let row = vm.rowsByID[id] else { return }
            if row.isGroup { vm.setExpanded(id, !vm.isExpanded(id)) } else { showInspector = true }
        }
        .overlay { if let reason = vm.emptyReason { MonitorEmptyView(reason: reason, vm: vm) } }
        .onHover { vm.pointer($0, over: .list) }
        .accessibilityLabel("Connections")
        .onChange(of: storedColumns, initial: true) { showColumns() }
        .onAppear { showColumns() }
        .onDisappear { model.monitorShowsHistory = false }
        .fitsColumns(all: vm.fitRequest, content(of:))
    }

    private func showColumns() {
        let shown = Self.customization(from: storedColumns)
        model.monitorShowsInterface = shown[visibility: "interface"] != .hidden
        model.monitorShowsHistory = shown[visibility: Self.historyColumnID] == .visible
    }

    private func content(of title: String) -> ColumnFit.Content? {
        let rows = vm.tableGroups.flatMap { [$0] + (vm.isExpanded($0.id) ? $0.servers : []) }
        if title == vm.firstColumnTitle {
            return (rows.map { [$0.title, $0.subtitle ?? ""].joined(separator: "  ") }, 84)
        }
        if title == "Network Rate" {
            return (rows.map { "\(Formatting.rate($0.rate.down))  \(Formatting.rate($0.rate.up))" }, 36)
        }
        if title == "Last" { return (rows.map { Formatting.relativeTime(from: $0.lastSeen, to: vm.now) }, 14) }
        guard let column = MonitorExport.Column.allCases.first(where: { $0.title == title }), column != .rule else { return nil }
        return (rows.map { column.value($0, raw: false) }, column == .location ? 40 : 0)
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

    private func expansion(_ id: String) -> Binding<Bool> {
        Binding(get: { vm.isExpanded(id) }, set: { vm.setExpanded(id, $0) })
    }
}


private struct MonitorNameCell: View {
    let row: MonitorRow

    var body: some View {
        if row.isGroup { group } else { server }
    }

    private var group: some View {
        HStack(spacing: Theme.Spacing.s) {
            groupIcon
            Text(row.title).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
            Text("\(row.childCount)")
                .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                .padding(.horizontal, 6).padding(.vertical, 1)
                .background(.quaternary, in: Capsule())
                .accessibilityLabel("\(row.childCount) \(row.childCount == 1 ? "server" : "servers")")
                .help(row.servers.count < row.childCount ? "First \(row.servers.count) of \(row.childCount) listed" : "")
        }
    }

    @ViewBuilder private var groupIcon: some View {
        switch row.grouping {
        case .flat: EmptyView()
        case .direction:
            Image(systemName: "arrow.up.arrow.down").foregroundStyle(.secondary).frame(width: 20, height: 20)
        case .network:
            Image(systemName: "point.3.connected.trianglepath.dotted").foregroundStyle(.secondary).frame(width: 20, height: 20)
        case .helper:
            Image(systemName: "gearshape.2").foregroundStyle(.secondary).frame(width: 20, height: 20)
        case .apps:
            if let app = row.app { AppIconTile(app: app, size: 20) }
        case .domains:
            Image(systemName: "network").foregroundStyle(.secondary).frame(width: 20, height: 20)
        case .countries:
            if let code = row.countryCode, code != "??" { CountryTag(code) }
            else { Image(systemName: "globe").foregroundStyle(.secondary).frame(width: 20, height: 20) }
        }
    }

    private var server: some View {
        HStack(spacing: Theme.Spacing.s) {
            if row.subtitle != nil, let app = row.app { AppIconTile(app: app, size: 16) }
            Text(row.title).lineLimit(1).truncationMode(.middle)
            if let sub = row.subtitle { Text(sub).foregroundStyle(.secondary).lineLimit(1) }
            if row.isIncoming {
                Image(systemName: "arrow.down.left").font(.caption).foregroundStyle(.secondary)
                    .help("Incoming connection").accessibilityLabel("Incoming")
            }
            if row.isNew {
                Circle().fill(Theme.accent).frame(width: 6, height: 6)
                    .help("New connection").accessibilityLabel("New")
            }
        }
        .opacity(row.isGone ? 0.45 : 1)
        .help(row.isGone ? "This connection is no longer listed and disappears shortly" : "")
    }
}

private struct MonitorRuleCell: View {
    @Environment(AppModel.self) private var model
    let row: MonitorRow

    var body: some View {
        if row.isListeningOnly {
            EmptyView()
        } else if row.isUndecided, let c = row.connection {
            HStack(spacing: 4) {
                button("Allow", "checkmark.circle", .allow, c)
                button("Deny", "xmark.circle", .deny, c)
            }
        } else if row.undecidedCount > 0 {
            HStack(spacing: 4) {
                RuleBadge(row.verdict)
                Image(systemName: "questionmark.circle.fill").foregroundStyle(Theme.accent)
                    .help("\(row.undecidedCount) undecided")
                    .accessibilityLabel("\(row.undecidedCount) undecided")
            }
        } else {
            RuleBadge(row.verdict)
        }
    }

    private func button(_ title: String, _ symbol: String, _ action: RuleAction, _ c: Connection) -> some View {
        Button { model.decideUndecided(action, for: c) } label: {
            Image(systemName: symbol).foregroundStyle(Theme.accent)
        }
        .buttonStyle(.borderless)
        .help("\(title) (undecided)")
        .accessibilityLabel("\(title) \(row.title)")
    }
}

private struct MonitorLastCell: View {
    let row: MonitorRow
    let now: Date

    var body: some View {
        if !row.isListeningOnly { activity }
    }

    private var activity: some View {
        HStack(spacing: 5) {
            if row.isLive && !row.isGroup { LiveDot(size: 6, pulses: false) }
            Text(Formatting.relativeTime(from: row.lastSeen, to: now))
                .foregroundStyle(row.isGroup ? .primary : .secondary).tabularNumbers()
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(row.isLive ? "Live, last activity \(Formatting.relativeTime(from: row.lastSeen, to: now))" : "Last activity \(Formatting.relativeTime(from: row.lastSeen, to: now))")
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

private struct MonitorLocationCell: View {
    @Environment(AppModel.self) private var model
    let row: MonitorRow

    var body: some View {
        HStack(spacing: 5) {
            ForEach(row.countryCodes.filter { CountryFlagImage.exists($0, in: model) }, id: \.self) { CountryFlagImage(code: $0, width: 16) }
            Text(row.location).foregroundStyle(.secondary).lineLimit(1)
        }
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
