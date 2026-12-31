import SwiftUI
import ENGFCore

struct MonitorRowMenu: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    let row: MonitorRow

    var body: some View {
        if let c = row.connection {
            connectionItems(c)
        } else if let socket = row.listening {
            Button(tr("New Rule for This App…"), systemImage: "plus") { model.presentNewRuleEditor(forApp: socket.app) }
            Button(tr("Copy Address"), systemImage: "doc.on.doc") { LogEventsView.copy(row.title) }
        } else {
            groupItems
        }
    }

    @ViewBuilder private func connectionItems(_ c: Connection) -> some View {
        Button(tr("Allow"), systemImage: "checkmark.circle") { decide(.allow, c) }
            .disabled(!row.isUndecided && !c.isDenied)
        Button(tr("Deny"), systemImage: "minus.circle") { decide(.deny, c) }
            .disabled(!row.isUndecided && c.isDenied)
        TemporaryConnectionMenu(model: model, connection: c)
        Divider()
        if let rule = model.decidingRule(for: c) {
            Button(tr("Go to Rule"), systemImage: "arrow.right.circle") { model.showRule(rule.id) }
        }
        if c.direction == .incoming {
            Menu(tr("Block Address"), systemImage: "hand.raised") {
                Button(tr("For 24 Hours")) { model.blockAddress(c.endpoint.ip, for: 86_400) }
                Button(tr("Permanently")) { model.blockAddress(c.endpoint.ip, for: nil) }
            }
        }
        Button(tr("Create Rule…"), systemImage: "plus.rectangle.on.rectangle") { model.presentNewRuleEditor(for: c) }
        Button(tr("Show Related"), systemImage: "magnifyingglass") { model.showInMonitor(c) }
        filterMenu(for: c)
        ViewScopeItems(app: c.app, country: c.endpoint.geo)
        NetworkObjectItems(entries: AppModel.objectEntries(for: c))
        Divider()
        Button(tr("Copy Address"), systemImage: "doc.on.doc") { LogEventsView.copy(c.endpoint.ip) }
        if let host = c.endpoint.host {
            Button(tr("Copy Host Name")) { LogEventsView.copy(host) }
        }
        Menu(tr("Capture##action"), systemImage: "antenna.radiowaves.left.and.right") {
            Button(tr("Export PCAP (flow metadata)…"), systemImage: "doc.text.magnifyingglass") { PCAPExport.run(for: c, in: model) }
            Button(tr("Capture Live Packets (60 s)…"), systemImage: "antenna.radiowaves.left.and.right") { PCAPExport.captureLive(for: c, in: model) }
            Button(tr("Capture All Traffic of \(c.app.name) (60 s)…"), systemImage: "waveform") { PCAPExport.captureApplication(c.app, in: model) }
        }
        if model.aiConfigured {
            Divider()
            Button(tr("Explain with AI"), systemImage: "sparkles") {
                model.selectedConnectionID = c.id
                model.askAIAbout(connection: c, id: c.id)
            }
        }
        Divider()
        Button(tr("Remove from History…"), systemImage: "trash", role: .destructive) { vm.pendingRemoval = [c] }
        hideItem(for: c.app)
    }

    @ViewBuilder private var groupItems: some View {
        let isOpen = vm.isExpanded(row.id)
        if let app = row.app {
            Button(tr("Allow All Connections…"), systemImage: "checkmark.circle") { askToDecide(.allow, for: app) }
            Button(tr("Deny All Connections…"), systemImage: "minus.circle") { askToDecide(.deny, for: app) }
            Button(tr("New Rule for This App…"), systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
            Menu(tr("Deny Temporarily"), systemImage: "timer") { TemporaryAppDenyItems(model: model, app: app) }
            Divider()
        }
        if case let shown = row.servers.compactMap(\.connection), !shown.isEmpty {
            Button(tr("Remove from History…"), systemImage: "trash", role: .destructive) { vm.pendingRemoval = shown }
            if let app = row.app { hideItem(for: app) }
            Divider()
        }
        ViewScopeItems(app: row.app, countryCode: row.countryCode.flatMap { $0 == "??" ? nil : $0 }, countryName: row.countryCode == nil ? nil : row.title)
        Divider()
        Button(isOpen ? tr("Collapse") : tr("Expand"), systemImage: isOpen ? "chevron.up" : "chevron.down") { vm.setExpanded(row.id, !isOpen) }
        if row.countryCode != "??" {
            Button(tr("Show Related"), systemImage: "magnifyingglass") { model.searchText = row.title }
        }
        groupFilterMenu
        Button(tr("Copy Name")) { LogEventsView.copy(row.title) }
    }

    private func askToDecide(_ action: RuleAction, for app: AppIdentity) {
        vm.appDecision = AppDecisionRequest(app: app, action: action)
    }

    @ViewBuilder private func hideItem(for app: AppIdentity) -> some View {
        if model.isHidden(app) {
            Button(tr("Show Connections of \(app.name)"), systemImage: "eye") { model.showConnections(of: app.id) }
        } else {
            Button(tr("Hide Connections of \(app.name)…"), systemImage: "eye.slash") { vm.pendingHide = app }
        }
    }

    private func filterMenu(for c: Connection) -> some View {
        Menu(tr("Add Filter"), systemImage: "line.3.horizontal.decrease.circle") {
            ForEach([MonitorCondition.Operator.equals, .notEquals]) { op in
                Section(op == .equals ? tr("Show only") : tr("Hide")) {
                    ForEach(MonitorCondition.Field.allCases) { field in
                        if let item = MonitorCondition.value(of: field, in: c) {
                            Button("\(field.title) \(op.title) \(item.display)") { model.addMonitorCondition(field, op, value: item.value) }
                        }
                    }
                }
            }
            Divider()
            Button(tr("Other…")) { model.monitorConditionEditor = MonitorCondition() }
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
            Menu(tr("Add Filter"), systemImage: "line.3.horizontal.decrease.circle") {
                Button(tr("Show only \(row.title)")) { model.addMonitorCondition(target.field, target.show, value: target.value) }
                Button(tr("Hide \(row.title)")) { model.addMonitorCondition(target.field, target.hide, value: target.value) }
            }
        }
    }

    private func decide(_ action: RuleAction, _ c: Connection) {
        if row.isUndecided { model.decideUndecided(action, for: c) } else { model.setDecision(action, for: c) }
    }
}
