import SwiftUI
import ENGFCore

struct SidebarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var groupPrompt: SidebarGroupPrompt?
    @State private var groupNameDraft = ""
    @State private var groupToDelete: RuleGroup?
    @State private var groupToUpdate: RuleGroup?
    @State private var dropTarget: UUID?
    @State private var editedAppGroup: EditedAppGroup?
    @State private var pane = SidebarPane.basic
    @State private var shownSelection: SidebarSelection?
    @AppStorage("engf.sidebar.appGroupsExpanded") private var appGroupsExpanded = true
    @AppStorage("engf.sidebar.logsExpanded") private var logsExpanded = true
    @AppStorage("engf.sidebar.monitorGroupingsExpanded") private var groupingsExpanded = true

    private struct EditedAppGroup: Identifiable { let id: UUID }
    @AppStorage("engf.sidebar.rulesGroupsExpanded") private var rulesGroupsExpanded = true

    var body: some View {
        List(selection: shownSelectionBinding) {
            if pane == .basic {
                monitorSection
                firewallSection
            } else {
                configurationSections
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .top, spacing: 0) { panePicker }
        .onChange(of: model.route, initial: true) { _, route in pane = .holding(route) }
        .onChange(of: selectionBinding.wrappedValue, initial: true) { _, selection in
            DispatchQueue.main.async { shownSelection = selection }
        }
        .onChange(of: pane) { _, pane in model.show(pane: pane) }
        .safeAreaInset(edge: .bottom, spacing: 0) { SidebarFooter() }
        .sheet(item: $groupToUpdate) { RuleGroupSubscribeSheet(group: $0) }
        .sheet(item: $editedAppGroup) { ApplicationGroupsSheet(initialSelection: $0.id) }
        .modifier(SidebarGroupDialogs(prompt: $groupPrompt, nameDraft: $groupNameDraft, groupToDelete: $groupToDelete,
                                      commit: commitGroupPrompt))
    }

    private var panePicker: some View {
        Picker(tr("Sidebar section"), selection: $pane) {
            ForEach(SidebarPane.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
    }


    @ViewBuilder private var monitorSection: some View {
        Section(tr("Monitor")) {
            networkMonitorRow
            if model.route == .networkMonitor, groupingsExpanded { groupingSubList }
            logsRow
            if model.route == .logs, logsExpanded { logsSubList }
            SidebarRouteRow(route: .traffic)
            if Route.map.isListed(by: model.features, current: model.route) { SidebarRouteRow(route: .map) }
            SidebarRouteRow(route: .alerts, badge: model.securityAlertCount)
            SidebarRouteRow(route: .incidents)
            SidebarRouteRow(route: .quarantine, badge: model.newApps.watches.count(where: \.isReady))
            SidebarRouteRow(route: .trackers)
            SidebarRouteRow(route: .localServices)
        }
    }

    @ViewBuilder private var firewallSection: some View {
        Section(tr("Firewall")) {
            rulesRow
            if model.route == .rules, rulesGroupsExpanded { rulesSubList }
            SidebarRouteRow(route: .blocklists)
            SidebarRouteRow(route: .services)
        }
    }


    @ViewBuilder private var configurationSections: some View {
        Section(tr("Overview")) {
            SidebarRouteRow(route: .configOverview)
        }
        Section(tr("Protection")) {
            SidebarRouteRow(route: .profiles)
            SidebarRouteRow(route: .detections)
        }
        Section(tr("Objects")) {
            applicationsRow
            if model.route == .applications, appGroupsExpanded { applicationsSubList }
            SidebarRouteRow(route: .hostGroups, badge: model.hostGroups.count)
            SidebarRouteRow(route: .portGroups, badge: model.portGroups.count)
            SidebarRouteRow(route: .schedules, badge: model.schedules.count)
            SidebarRouteRow(route: .hosts)
        }
        Section(tr("Tools")) {
            Label(Route.networkTools.title, systemImage: Route.networkTools.symbolName)
                .tag(SidebarSelection.route(.networkTools))
            ForEach(NetworkTool.allCases) { tool in
                Label(tool.title, systemImage: tool.symbolName)
                    .padding(.leading, subListIndent)
                    .tag(SidebarSelection.networkTool(tool))
            }
        }
    }


    private var shownSelectionBinding: Binding<SidebarSelection?> {
        Binding(get: { shownSelection }, set: { selection in
            shownSelection = selection
            selectionBinding.wrappedValue = selection
        })
    }

    private var selectionBinding: Binding<SidebarSelection?> {
        Binding(
            get: {
                if model.route == .rules, rulesGroupsExpanded {
                    if case .group(let id) = model.effectiveRulesScope { return .ruleGroup(id) }
                    if case .smart(let list) = model.effectiveRulesScope { return .smart(list) }
                    return .allRules
                }
                if model.route == .logs, logsExpanded { return .logCategory(model.logCategory) }
                if model.route == .networkTools { return .networkTool(model.networkTool) }
                if model.route == .networkMonitor, groupingsExpanded { return .monitorGrouping(model.monitorGrouping) }
                if model.route == .applications, appGroupsExpanded {
                    let shown = model.applicationsGroupID.flatMap { id in
                        model.appGroups.contains { $0.id == id } || AutomaticAppGroup.allCases.contains { $0.id == id } ? id : nil
                    }
                    return shown.map { .appGroup($0) } ?? .allApplications
                }
                return .route(model.route)
            },
            set: { selection in
                switch selection {
                case .none:
                    break
                case .route(let r):
                    model.select(r)
                    if r == .rules { model.rulesScope = .all }
                    if r == .applications { model.applicationsGroupID = nil }
                case .allRules:
                    model.select(.rules)
                    model.rulesScope = .all
                case .smart(let list):
                    model.select(.rules)
                    model.rulesScope = .smart(list)
                case .ruleGroup(let id):
                    model.select(.rules)
                    model.rulesScope = .group(id)
                case .allApplications:
                    model.select(.applications)
                    model.applicationsGroupID = nil
                case .appGroup(let id):
                    model.select(.applications)
                    model.applicationsGroupID = id
                case .networkTool(let tool):
                    model.networkTool = tool
                    model.select(.networkTools)
                case .monitorGrouping(let grouping):
                    model.monitorGrouping = grouping
                    model.select(.networkMonitor)
                case .logCategory(let category):
                    model.logCategory = category
                    model.select(.logs)
                }
            }
        )
    }


    private var rulesRow: some View {
        Label {
            HStack(spacing: Theme.Spacing.row) {
                Text(Route.rules.title)
                Spacer(minLength: Theme.Spacing.xs)
                SidebarCount(model.ruleCount)
                disclosure(.rules, expanded: $rulesGroupsExpanded) { model.rulesScope = .all }
                    .help(isOpen(.rules, rulesGroupsExpanded) ? tr("Collapse the rule list") : tr("Expand the rule list"))
                    .accessibilityLabel(isOpen(.rules, rulesGroupsExpanded) ? tr("Collapse rule groups") : tr("Expand rule groups"))
            }
        } icon: {
            Image(systemName: Route.rules.symbolName)
        }
        .tag(SidebarSelection.route(.rules))
    }

    private func isOpen(_ route: Route, _ expanded: Bool) -> Bool { SidebarDisclosure(isCurrent: model.route == route, isExpanded: expanded).isOpen }

    private func disclosure(_ route: Route, expanded: Binding<Bool>, opened: @escaping () -> Void = {}) -> some View {
        Button {
            let isCurrent = model.route == route
            withAnimation(Motion.animation(Motion.disclosure, reduceMotion: reduceMotion)) {
                expanded.wrappedValue = SidebarDisclosure(isCurrent: isCurrent, isExpanded: expanded.wrappedValue).expandedAfterPress
            }
            guard !isCurrent else { return }
            model.select(route)
            opened()
        } label: {
            Image(systemName: isOpen(route, expanded.wrappedValue) ? "chevron.down" : "chevron.right")
                .font(.egBadge)
                .foregroundStyle(.secondary)
                .frame(width: 16, height: 16)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }


    private var networkMonitorRow: some View {
        disclosureRow(.networkMonitor, count: model.connectionCount, expanded: $groupingsExpanded, list: .groupings)
    }

    private var logsRow: some View {
        disclosureRow(.logs, count: 0, expanded: $logsExpanded, list: .logTopics)
    }

    private enum SubList {
        case groupings, logTopics

        func help(isOpen: Bool) -> String {
            switch self {
            case .groupings: isOpen ? tr("Hide the groupings") : tr("Show the groupings")
            case .logTopics: isOpen ? tr("Hide the log topics") : tr("Show the log topics")
            }
        }

        func accessibilityLabel(isOpen: Bool) -> String {
            switch self {
            case .groupings: isOpen ? tr("Collapse groupings") : tr("Expand groupings")
            case .logTopics: isOpen ? tr("Collapse log topics") : tr("Expand log topics")
            }
        }
    }

    private static func help(_ grouping: ConnectionGrouping) -> String {
        switch grouping {
        case .apps: tr("Group connections by apps")
        case .domains: tr("Group connections by domains")
        case .countries: tr("Group connections by countries")
        case .direction: tr("Group connections by direction")
        case .network: tr("Group connections by network")
        case .helper: tr("Group connections by helper")
        case .flat: tr("List every connection on its own")
        }
    }

    private func disclosureRow(_ route: Route, count: Int, expanded: Binding<Bool>, list: SubList) -> some View {
        Label {
            HStack(spacing: Theme.Spacing.row) {
                Text(route.title)
                Spacer(minLength: Theme.Spacing.xs)
                if count > 0 { SidebarCount(count) }
                disclosure(route, expanded: expanded)
                    .help(list.help(isOpen: isOpen(route, expanded.wrappedValue)))
                    .accessibilityLabel(list.accessibilityLabel(isOpen: isOpen(route, expanded.wrappedValue)))
            }
        } icon: {
            Image(systemName: route.symbolName)
        }
        .tag(SidebarSelection.route(route))
    }

    @ViewBuilder
    private var groupingSubList: some View {
        ForEach(ConnectionGrouping.allCases.filter { $0 != .countries || model.settings.showLocations }) { grouping in
            Label(grouping == .flat ? tr("Ungrouped") : grouping.title, systemImage: grouping.symbolName)
                .padding(.leading, subListIndent)
                .help(Self.help(grouping))
                .tag(SidebarSelection.monitorGrouping(grouping))
        }
    }

    @ViewBuilder
    private var logsSubList: some View {
        ForEach(LogCategory.listed(features: model.features, current: model.route == .logs ? model.logCategory : nil)) { category in
            Label(category == .all ? tr("All Logs") : category.title, systemImage: category.symbol)
                .padding(.leading, subListIndent)
                .tag(SidebarSelection.logCategory(category))
        }
    }


    private var applicationsRow: some View {
        Label {
            HStack(spacing: Theme.Spacing.row) {
                Text(Route.applications.title)
                Spacer(minLength: Theme.Spacing.xs)
                disclosure(.applications, expanded: $appGroupsExpanded)
                    .accessibilityLabel(isOpen(.applications, appGroupsExpanded) ? tr("Collapse application groups") : tr("Expand application groups"))
            }
        } icon: {
            Image(systemName: Route.applications.symbolName)
        }
        .tag(SidebarSelection.route(.applications))
    }

    @ViewBuilder
    private var applicationsSubList: some View {
        Label(tr("All Applications"), systemImage: "square.grid.2x2")
            .padding(.leading, subListIndent)
            .tag(SidebarSelection.allApplications)

        ForEach(model.appGroups) { group in
            SidebarSubRow(title: group.name, symbol: "square.stack.3d.up", count: group.members.count, indent: subListIndent)
            .contextMenu {
                Button(tr("Edit Group…"), systemImage: "pencil") { editedAppGroup = EditedAppGroup(id: group.id) }
            }
            .sidebarDrop(group.id, target: $dropTarget) { model.addApplications(AppDrag.ids(from: $0), toGroup: group.id) }
            .tag(SidebarSelection.appGroup(group.id))
        }

        let counts = model.automaticAppGroupCounts
        ForEach(AutomaticAppGroup.allCases, id: \.self) { group in
            if let count = counts[group] {
                SidebarSubRow(title: group.title, symbol: group.symbolName, count: count, indent: subListIndent)
                    .tag(SidebarSelection.appGroup(group.id))
            }
        }

        Button { beginGroupPrompt(.newAppGroup) } label: {
            Label(tr("New Application Group"), systemImage: "plus").font(.callout)
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, subListIndent)
    }


    private let subListIndent = Theme.Spacing.l

    @ViewBuilder
    private var rulesSubList: some View {
        Label {
            HStack {
                Text(tr("All Rules"))
                Spacer()
                SidebarCount(model.rules.count)
            }
        } icon: {
            Image(systemName: "list.bullet.rectangle")
        }
        .padding(.leading, subListIndent)
        .dropDestination(for: String.self) { payloads, _ in
            model.automaticSeparator(draggedAs: RuleDrag.ids(from: payloads)) != nil
        }
        .tag(SidebarSelection.allRules)

        SidebarSmartRow(list: .active, indent: subListIndent)
        SidebarSmartRow(list: .allowed, indent: subListIndent)
        SidebarSmartRow(list: .denied, indent: subListIndent)
        SidebarSmartRow(list: .broad, indent: subListIndent)
        Divider()
        SidebarSmartRow(list: .recentChanges, indent: subListIndent)
        SidebarSmartRow(list: .recentlyUsed, indent: subListIndent)
        Divider()
        SidebarSmartRow(list: .temporary, indent: subListIndent)
            .draggable(RuleDrag.payload(RuleSeparator.Automatic.temporary.dragID))
        SidebarSmartRow(list: .unapproved, indent: subListIndent)
            .draggable(RuleDrag.payload(RuleSeparator.Automatic.unapproved.dragID))

        ForEach(RuleGroupOrder.sorted(model.groups)) { group in
            SidebarRuleGroupRow(group: group, indent: subListIndent, dropTarget: $dropTarget,
                                rename: { beginGroupPrompt(.rename(group)) }, delete: { groupToDelete = group },
                                update: { groupToUpdate = group })
                .tag(SidebarSelection.ruleGroup(group.id))
        }

        Button(action: { beginGroupPrompt(.newRuleGroup) }) {
            Label(tr("New Rule Group"), systemImage: "plus").font(.callout)
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, subListIndent)
        .help(tr("Create a rule group"))
    }

    private func beginGroupPrompt(_ prompt: SidebarGroupPrompt) {
        groupNameDraft = prompt.initialName
        groupPrompt = prompt
    }

    private func commitGroupPrompt(_ prompt: SidebarGroupPrompt) {
        guard let name = SidebarGroupPrompt.acceptedName(groupNameDraft) else { return }
        switch prompt {
        case .newRuleGroup:
            let created = model.addGroup(name: name, color: model.nextGroupColor)
            model.rulesScope = .group(created.id)
        case .newAppGroup:
            let created = model.addAppGroup(name: name)
            guard model.appGroups.contains(where: { $0.id == created.id }) else { return }
            model.applicationsGroupID = created.id
            editedAppGroup = EditedAppGroup(id: created.id)
        case .rename(let group):
            guard var renamed = model.group(id: group.id), name != renamed.title else { return }
            renamed.name = name
            model.updateGroup(renamed)
        }
    }
}

#Preview("Sidebar") {
    SidebarView()
        .environment(AppModel.preview)
        .frame(width: 240, height: 600)
}
