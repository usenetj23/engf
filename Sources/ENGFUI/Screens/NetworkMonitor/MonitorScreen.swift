import SwiftUI
import ENGFCore

struct NetworkMonitorScreen: View {
    @Environment(AppModel.self) private var model
    @State private var vm = MonitorViewModel()
    @AppStorage("engf.monitor.showInspector") private var showInspector = true

    private var focus: (text: String, reset: String, clear: () -> Void)? {
        if let app = model.monitorFocusApp {
            return (tr("Showing only \(AppDisplayName.resolve(app))'s connections."), tr("Show All Apps"), { model.monitorFocusApp = nil })
        }
        if let section = model.ruleSeparators.first(where: { $0.id == model.monitorFocusSeparator }) {
            return (tr("Showing only connections decided in “\(section.name)”."), tr("Show All Connections"), { model.monitorFocusSeparator = nil })
        }
        if let title = model.monitorFocusRule.flatMap(model.focusTitle(rule:)) {
            return (tr("Showing only connections decided by: \(title)"), tr("Show All Connections"), { model.monitorFocusRule = nil })
        }
        return nil
    }

    private var inspectorLabel: String { showInspector ? tr("Hide Inspector") : tr("Show Inspector") }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        if model.settings.learningReviewSince != nil && model.settings.learningUntil == nil {
            ToolbarItem(placement: .primaryAction) {
                Button(tr("Review Learning"), systemImage: "checklist") { model.isLearningReviewShown = true }
                    .help(tr("Review Learning"))
            }
        }
        ToolbarItem(placement: .primaryAction) {
            MonitorGroupingPicker()
        }
        ToolbarItem(placement: .primaryAction) {
            MonitorModeMenu()
        }
        ToolbarItem(placement: .primaryAction) { MonitorExportMenu(vm: vm) }
        ToolbarItemGroup(placement: .primaryAction) {
            Button(tr("Logs"), systemImage: "list.bullet.rectangle") { model.showLogs() }
                .help(tr("Logs: network traffic, routing, DNS, alarms and configuration changes"))
            Button(tr("Network Tools"), systemImage: "stethoscope") { model.showNetworkTools() }
                .help(tr("Network Tools: DNS benchmark, ping and jitter, Wi-Fi status"))
        }
        ToolbarItem(placement: .primaryAction) {
            Button(tr("Packet Captures"), systemImage: "waveform.badge.magnifyingglass") { model.showCaptures() }
                .help(tr("Packet Captures"))
        }
        ToolbarItem(placement: .primaryAction) {
            Button(tr("Inspector"), systemImage: "sidebar.trailing") { showInspector.toggle() }
                .help(inspectorLabel)
                .keyboardShortcut("i", modifiers: [.command, .option])
                .accessibilityLabel(inspectorLabel)
        }
        ToolbarItem(placement: .primaryAction) {
            ControlGroup {
                ViewScopeButton()
                ConnectionFiltersMenu(isMonitor: true)
                MonitorSavedSearchesMenu()
            } label: {
                Label(tr("Filters"), systemImage: "line.3.horizontal.decrease")
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            MonitorTrafficStrip(vm: vm)
                .padding(EdgeInsets(top: Theme.Spacing.screen, leading: Theme.Spacing.screen, bottom: Theme.Spacing.s, trailing: Theme.Spacing.screen))
            if let focus { MonitorFocusBanner(text: focus.text, reset: focus.reset, onReset: focus.clear) }
            MonitorTableBar(vm: vm)
            MonitorTable(vm: vm, showInspector: $showInspector)
        }
        .navigationTitle(Route.networkMonitor.title)
        .modifier(MonitorSubtitle())
        .toolbar { toolbar }
        .columnInspector(isPresented: $showInspector) { MonitorInspectorPane(vm: vm) }
        .modifier(MonitorConfirmations(vm: vm))
        .onChange(of: showInspector) { if !showInspector { vm.pointer(false, over: .inspector) } }
        .onAppear { vm.start(model: model) }
        .onChange(of: model.shownAgain) { vm.refresh() }
        .modifier(MonitorRefresh(vm: vm))
        .onDisappear { vm.stop() }
        .onChange(of: model.selectedConnectionID) {
            let id = model.selectedConnectionID
            if id != nil { vm.selectedGroupID = nil }
            vm.reveal(id)
        }
        .onChange(of: vm.hasLoaded) {
            guard vm.hasLoaded else { return }
            vm.reveal(model.selectedConnectionID)
        }
    }
}

private struct MonitorSubtitle: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View { content.navigationSubtitle(model.viewScope.subtitle(model.monitorSummary)) }
}

private struct MonitorInspectorPane: View {
    let vm: MonitorViewModel

    var body: some View {
        MonitorInspector(vm: vm)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .contentShape(Rectangle())
            .onHover { inside in vm.pointer(inside, over: .inspector) }
            .onDisappear { vm.pointer(false, over: .inspector) }
    }
}

private struct MonitorConfirmations: ViewModifier {
    @Environment(AppModel.self) private var model
    @Bindable var vm: MonitorViewModel

    func body(content: Content) -> some View {
        content
            .confirming($vm.pendingRemoval, title: { tr("Remove \($0.count) connections from history?") },
                        message: { _ in tr("Their entries in the connection log go too. Traffic totals stay.") }) { removed in
                Button(tr("Remove"), role: .destructive) { model.removeFromHistory(removed) }
            }
            .confirming($vm.pendingHide, title: { tr("Hide the connections of \($0.name)?") },
                        message: { _ in tr("Its connections become one row without destinations and leave no entry in the connection log. Rules, alerts and traffic totals work as before.") }) { app in
                Button(tr("Hide and Remove History"), role: .destructive) { model.hideConnections(of: app) }
            }
            .confirming($vm.appDecision, title: DecisionText.title, message: { DecisionText.message($0, model: model) }) { request in
                Button(DecisionText.button(request), role: request.action == .deny ? .destructive : nil) { model.setAppWideDecision(request.action, for: request.app) }
            }
            .sheet(item: Bindable(model).monitorConditionEditor) { MonitorConditionSheet(condition: $0).environment(model) }
    }
}

private extension View {
    func confirming<Value, Action: View>(_ pending: Binding<Value?>, title: (Value) -> String, message: @escaping (Value) -> String,
                                         @ViewBuilder action: @escaping (Value) -> Action) -> some View {
        return confirmationDialog(pending.wrappedValue.map(title) ?? "", isPresented: pending.isPresent(), titleVisibility: .visible, presenting: pending.wrappedValue) { value in
            action(value)
            Button(tr("Cancel"), role: .cancel) {}
        } message: { value in
            Text(message(value))
        }
    }
}

private struct MonitorRefresh: ViewModifier {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel

    func body(content: Content) -> some View {
        content
            .onChange(of: vm.sortOrder) { vm.refresh() }
            .onChange(of: model.monitorGrouping) { vm.refresh() }
            .onChange(of: model.monitorFilter) { vm.refresh() }
            .onChange(of: model.viewScope) { vm.refresh() }
            .onChange(of: model.monitorRange) { vm.refresh() }
            .onChange(of: model.monitorSpan) { vm.refresh() }
            .onChange(of: model.searchText) {
                if model.applySavedSearchChoice() { return }
                vm.searchChanged(model.searchText)
            }
            .onChange(of: [model.settings.monitorHidesListening, model.settings.monitorHidesLoopback]) { vm.refresh() }
            .onChange(of: model.monitorFocusApp) { vm.refresh() }
            .onChange(of: [model.monitorFocusSeparator, model.monitorFocusRule]) { vm.refresh() }
    }
}

#Preview("Network Monitor") {
    NetworkMonitorScreen()
        .environment(AppModel.preview)
        .frame(width: 1100, height: 720)
}
