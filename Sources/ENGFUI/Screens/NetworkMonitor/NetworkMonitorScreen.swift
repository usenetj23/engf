import SwiftUI
import ENGFCore

struct NetworkMonitorScreen: View {
    @Environment(AppModel.self) private var model
    @State private var vm = MonitorViewModel()
    @AppStorage("engf.monitor.showInspector") private var showInspector = true

    @ViewBuilder private var focusBanner: some View {
        if let focus = model.monitorFocusApp {
            MonitorFocusBanner(text: "Showing only \(AppDisplayName.resolve(focus))'s connections.", reset: "Show All Apps") {
                model.monitorFocusApp = nil
            }
        } else if let section = model.ruleSeparators.first(where: { $0.id == model.monitorFocusSeparator }) {
            MonitorFocusBanner(text: "Showing only connections decided in “\(section.name)”.", reset: "Show All Connections") {
                model.monitorFocusSeparator = nil
            }
        } else if let title = model.monitorFocusRule.flatMap(model.focusTitle(rule:)) {
            MonitorFocusBanner(text: "Showing only connections decided by: \(title)", reset: "Show All Connections") {
                model.monitorFocusRule = nil
            }
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        if model.settings.learningReviewSince != nil && model.settings.learningUntil == nil {
            ToolbarItem(placement: .primaryAction) {
                Button("Review Learning", systemImage: "checklist") { model.isLearningReviewShown = true }
                    .help("Review Learning")
            }
        }
        ToolbarItem(placement: .primaryAction) { MonitorGroupingPicker() }
        ToolbarItem(placement: .primaryAction) { MonitorExpandButton(vm: vm) }
        ToolbarItem(placement: .primaryAction) { MonitorFiltersMenu() }
        ToolbarItem(placement: .primaryAction) { MonitorModeMenu() }
        ToolbarItem(placement: .primaryAction) { MonitorColumnsMenu(vm: vm) }
        ToolbarItem(placement: .primaryAction) { MonitorExportMenu(vm: vm) }
        ToolbarItem(placement: .primaryAction) {
            Button("Connection Log", systemImage: "list.bullet.rectangle") { model.openWindow(id: AppModel.logWindowID) }
                .help("Connection Log")
        }
        ToolbarItem(placement: .primaryAction) {
            Button("Packet Captures", systemImage: "waveform.badge.magnifyingglass") { model.showCaptures() }
                .help("Packet Captures")
        }
        ToolbarItem(placement: .primaryAction) {
            Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                .help(showInspector ? "Hide Inspector" : "Show Inspector")
                .keyboardShortcut("i", modifiers: [.command, .option])
                .accessibilityLabel(showInspector ? "Hide Inspector" : "Show Inspector")
        }
    }

    var body: some View {
        @Bindable var vm = vm
        @Bindable var model = model
        VStack(spacing: 0) {
            MonitorTrafficStrip()
                .padding([.horizontal, .top], Theme.Spacing.screen)
                .padding(.bottom, Theme.Spacing.s)
            focusBanner
            if model.monitorFilter.isActive || !model.monitorFilter.conditions.isEmpty { MonitorFilterBar() }
            MonitorTable(vm: vm, showInspector: $showInspector)
        }
        .navigationTitle(Route.networkMonitor.title)
        .navigationSubtitle(model.monitorSummary)
        .toolbar { toolbar }
        .inspector(isPresented: $showInspector) {
            MonitorInspector(vm: vm)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .contentShape(Rectangle())
                .onHover { vm.pointer($0, over: .inspector) }
                .onDisappear { vm.pointer(false, over: .inspector) }
                .inspectorColumnWidth(min: 280, ideal: 300, max: 380)
        }
        .confirmationDialog(vm.appDecision.map { DecisionText.title($0) } ?? "",
                            isPresented: Binding(get: { vm.appDecision != nil }, set: { if !$0 { vm.appDecision = nil } }),
                            titleVisibility: .visible, presenting: vm.appDecision) { request in
            Button(DecisionText.button(request), role: request.action == .deny ? .destructive : nil) {
                model.setAppWideDecision(request.action, for: request.app)
            }
            Button("Cancel", role: .cancel) {}
        } message: { request in
            Text(DecisionText.message(request, model: model))
        }
        .sheet(item: $model.monitorConditionEditor) { MonitorConditionSheet(condition: $0).environment(model) }
        .onChange(of: showInspector) { _, shown in
            if !shown { vm.pointer(false, over: .inspector) }
        }
        .onAppear { vm.start(model: model) }
        .modifier(MonitorRefresh(vm: vm))
        .onDisappear { vm.stop() }
        .onChange(of: model.selectedConnectionID) { _, id in
            if let id { vm.selectedGroupID = nil; vm.reveal(id) }
        }
        .onChange(of: vm.hasLoaded) { _, loaded in
            if loaded { vm.reveal(model.selectedConnectionID) }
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
            .onChange(of: model.monitorRange) { vm.refresh() }
            .onChange(of: model.monitorSpan) { vm.refresh() }
            .onChange(of: model.searchText) { vm.refresh() }
            .onChange(of: [model.settings.monitorHidesListening, model.settings.monitorHidesLoopback]) { vm.refresh() }
            .onChange(of: model.monitorFocusApp) { vm.refresh() }
            .onChange(of: [model.monitorFocusSeparator, model.monitorFocusRule]) { vm.refresh() }
    }
}

private struct MonitorColumnsMenu: View {
    let vm: MonitorViewModel

    var body: some View {
        Menu("Columns", systemImage: "tablecells") {
            Button("Size Columns to Fit") { vm.fitRequest += 1 }
                .help("Resize the shown columns to fit their titles and contents")
            Button("Reset Sort Order") { vm.sortOrder = MonitorViewModel.defaultSortOrder }
                .help("Sort by the last activity again")
        }
        .help("Column widths and sort order")
    }
}

private struct MonitorExpandButton: View {
    let vm: MonitorViewModel

    var body: some View {
        let collapse = vm.allExpanded
        Button(collapse ? "Collapse All" : "Expand All", systemImage: collapse ? "rectangle.compress.vertical" : "rectangle.expand.vertical") {
            vm.setAllExpanded(!collapse)
        }
        .disabled(!vm.hasGroups)
        .help(collapse ? "Collapse all groups" : "Expand all groups")
    }
}

private struct MonitorGroupingPicker: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var model = model
        Picker("Group by", selection: $model.monitorGrouping) {
            ForEach(ConnectionGrouping.allCases.filter { $0 != .countries || model.settings.showLocations }) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .help("Group connections by")
        .accessibilityLabel("Group by")
    }
}

private struct MonitorFiltersMenu: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Menu {
            Section("Rule") {
                Picker("Rule", selection: $model.monitorFilter.decision) {
                    ForEach(MonitorDecision.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("State") {
                Picker("State", selection: $model.monitorFilter.state) {
                    ForEach(MonitorFilter.State.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("Activity") {
                Toggle("Live Only", isOn: $model.monitorFilter.liveOnly)
            }
            Section("Show") {
                Toggle("Hide Listening", isOn: model.setting(\.monitorHidesListening))
                Toggle("Hide Loopback", isOn: model.setting(\.monitorHidesLoopback))
                Toggle("Look Up Host Names", isOn: model.setting(\.resolveHostNames))
            }
            Section("Direction") {
                Picker("Direction", selection: $model.monitorFilter.direction) {
                    ForEach(MonitorFilter.Direction.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("Protocol") {
                ForEach(TransportProtocol.allCases, id: \.self) { proto in
                    Toggle(proto.title, isOn: Binding(
                        get: { model.monitorFilter.transports.contains(proto) },
                        set: { if $0 { model.monitorFilter.transports.insert(proto) } else { model.monitorFilter.transports.remove(proto) } }))
                }
            }
            Button("Add Filter…", systemImage: "plus.circle") { model.monitorConditionEditor = MonitorCondition() }
            Divider()
            Button("Reset Filters") { model.monitorFilter = MonitorFilter() }.disabled(!model.monitorFilter.isActive)
        } label: {
            Label("Filters", systemImage: model.monitorFilter.isActive ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .help("Filter connections")
        .accessibilityLabel(model.monitorFilter.isActive ? "Filters, active" : "Filters")
    }
}

private struct MonitorModeMenu: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Menu {
            Picker("Operating Mode", selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .user) })) {
                ForEach(OperatingMode.allCases) { Label($0.longTitle, systemImage: $0.symbolName).tag($0) }
            }
            .pickerStyle(.inline).labelsHidden()
        } label: {
            Label(model.monitorOnly ? "Monitoring Only" : model.mode.longTitle, systemImage: model.monitorOnly ? "eye" : model.mode.symbolName)
                .labelStyle(.titleAndIcon)
        }
        .help(model.monitorOnly ? "Nothing is blocked" : model.mode.summary)
        .accessibilityLabel(model.monitorOnly ? "Monitoring only" : "Operating mode: \(model.mode.longTitle)")
    }
}

private struct MonitorFocusBanner: View {
    let text: String
    let reset: String
    let onReset: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            Image(systemName: "binoculars")
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)
            Text(text)
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(reset, action: onReset)
        }
        .padding(.horizontal, Theme.Spacing.screen)
        .padding(.vertical, Theme.Spacing.s)
        .background(Theme.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .padding(.horizontal, Theme.Spacing.screen)
        .padding(.bottom, Theme.Spacing.s)
    }
}

#Preview("Network Monitor") {
    NetworkMonitorScreen().environment(AppModel.preview).frame(width: 1100, height: 720)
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
        if f.liveOnly { parts.append("Live Only") }
        if f.direction != .all { parts.append(f.direction.title) }
        if !f.transports.isEmpty { parts.append(f.transports.map(\.title).sorted().joined(separator: ", ")) }
        for condition in f.conditions where !condition.isEmpty { parts.append(condition.summary) }
        return parts.joined(separator: ", ")
    }
}

private struct MonitorFilterBar: View {
    @Environment(AppModel.self) private var model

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
            Button("Add Filter", systemImage: "plus") { model.monitorConditionEditor = MonitorCondition() }
            Button("Reset Filters") { model.monitorFilter = MonitorFilter() }
        }
        .padding(.horizontal, Theme.Spacing.screen).padding(.vertical, Theme.Spacing.xs)
        .background(.bar)
    }

    private func chip(_ text: String, edit: (() -> Void)?, remove: (() -> Void)?) -> some View {
        HStack(spacing: 4) {
            Text(text).font(.callout).lineLimit(1)
            if let edit {
                Button(action: edit) { Image(systemName: "pencil") }.buttonStyle(.plain).help("Change this filter")
            }
            if let remove {
                Button(action: remove) { Image(systemName: "xmark.circle.fill") }.buttonStyle(.plain).foregroundStyle(.secondary)
                    .help("Remove this filter")
            }
        }
        .padding(.horizontal, 8).padding(.vertical, 3)
        .background(.quaternary, in: Capsule())
    }
}
