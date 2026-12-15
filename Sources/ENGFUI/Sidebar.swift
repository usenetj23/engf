import SwiftUI
import ENGFCore

enum SidebarSelection: Hashable {
    case route(Route)
    case allRules
    case smart(RuleSmartList)
    case ruleGroup(UUID)
    case allApplications
    case appGroup(UUID)
    case logCategory(LogCategory)
    case monitorGrouping(ConnectionGrouping)
    case networkTool(NetworkTool)
}

enum SidebarPane: String, CaseIterable {
    case basic = "Basic", configuration = "Configuration"

    var firstRoute: Route { self == .basic ? .networkMonitor : .configOverview }

    static func holding(_ route: Route) -> SidebarPane {
        [.configOverview, .profiles, .detections, .applications, .hostGroups, .portGroups, .schedules, .hosts, .networkTools].contains(route) ? .configuration : .basic
    }
}

struct SidebarView: View {
    @Environment(AppModel.self) private var model

    @State private var groupPrompt: GroupPrompt?
    @State private var groupNameDraft = ""
    @State private var groupToDelete: RuleGroup?
    @State private var dropTarget: UUID?
    @State private var editedAppGroup: EditedAppGroup?
    @State private var pane = SidebarPane.basic
    @State private var shownSelection: SidebarSelection?
    @AppStorage("engf.sidebar.appGroupsExpanded") private var appGroupsExpanded = true
    @AppStorage("engf.sidebar.logsExpanded") private var logsExpanded = true
    @AppStorage("engf.sidebar.monitorGroupingsExpanded") private var groupingsExpanded = true

    private struct EditedAppGroup: Identifiable { let id: UUID }
    @AppStorage("engf.sidebar.rulesGroupsExpanded") private var rulesGroupsExpanded = true

    enum GroupPrompt: Identifiable {
        case new
        case rename(RuleGroup)
        case newAppGroup
        var id: String {
            switch self { case .new: "new"; case .rename(let g): g.id.uuidString; case .newAppGroup: "new-app-group" }
        }
        var title: String {
            switch self { case .new: "New Rule Group"; case .rename: "Rename Group"; case .newAppGroup: "New Application Group" }
        }
        var confirmTitle: String {
            switch self { case .new, .newAppGroup: "Create"; case .rename: "Rename" }
        }
    }

    var body: some View {
        List(selection: shownSelectionBinding) {
            switch pane {
            case .basic:
                Section("Monitor") {
                    networkMonitorRow
                    if model.route == .networkMonitor, groupingsExpanded {
                        groupingSubList
                    }
                    logsRow
                    if model.route == .logs, logsExpanded {
                        logsSubList
                    }
                    row(.traffic)
                    row(.map)
                    row(.alerts, badge: model.securityAlertCount)
                    row(.incidents)
                    row(.trackers)
                    row(.localServices)
                }
                Section("Firewall") {
                    rulesRow
                    if model.route == .rules, rulesGroupsExpanded {
                        rulesSubList
                    }
                    row(.blocklists)
                    row(.services)
                }
            case .configuration:
                Section("Overview") {
                    row(.configOverview)
                }
                Section("Firewall") {
                    row(.profiles)
                }
                Section("Protection") {
                    row(.detections)
                }
                Section("Objects") {
                    applicationsRow
                    if model.route == .applications, appGroupsExpanded {
                        applicationsSubList
                    }
                    row(.hostGroups, badge: model.hostGroups.count)
                    row(.portGroups, badge: model.portGroups.count)
                    row(.schedules, badge: model.schedules.count)
                    row(.hosts)
                }
                Section("Tools") {
                    Label(Route.networkTools.title, systemImage: Route.networkTools.symbolName)
                        .tag(SidebarSelection.route(.networkTools))
                    ForEach(NetworkTool.allCases) { tool in
                        Label(tool.title, systemImage: tool.symbolName)
                            .padding(.leading, subListIndent)
                            .tag(SidebarSelection.networkTool(tool))
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .top, spacing: 0) {
            Picker("Sidebar section", selection: $pane) {
                ForEach(SidebarPane.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        }
        .onChange(of: model.route, initial: true) { _, route in pane = .holding(route) }
        .onChange(of: selectionBinding.wrappedValue, initial: true) { _, selection in
            DispatchQueue.main.async { shownSelection = selection }
        }
        .onChange(of: pane) { _, pane in model.show(pane: pane) }
        .safeAreaInset(edge: .bottom, spacing: 0) { SidebarFooter() }
        .sheet(item: $editedAppGroup) { ApplicationGroupsSheet(initialSelection: $0.id) }
        .alert(groupPrompt?.title ?? "",
               isPresented: Binding(get: { groupPrompt != nil }, set: { if !$0 { groupPrompt = nil } }),
               presenting: groupPrompt) { prompt in
            TextField("Group name", text: $groupNameDraft)
            Button(prompt.confirmTitle) { commitGroupPrompt(prompt) }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Delete the group “\(groupToDelete?.name ?? "")”?",
                            isPresented: Binding(get: { groupToDelete != nil }, set: { if !$0 { groupToDelete = nil } }),
                            titleVisibility: .visible, presenting: groupToDelete) { group in
            Button("Delete Group and Its Rules", role: .destructive) {
                model.deleteGroup(group.id)
                if case .group(let id) = model.rulesScope, id == group.id { model.rulesScope = .all }
            }
            Button("Cancel", role: .cancel) {}
        } message: { group in
            let n = model.rules.filter { $0.groupID == group.id }.count
            Text(n == 0 ? "The group is empty. This can't be undone."
                        : "This also deletes its \(n) \(n == 1 ? "rule" : "rules"). This can't be undone.")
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
            HStack(spacing: 6) {
                Text(Route.rules.title)
                Spacer(minLength: 4)
                countText(model.ruleCount)
                Button { toggleRulesGroups() } label: {
                    Image(systemName: rulesGroupsExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 16, height: 16)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(rulesGroupsExpanded ? "Collapse the rule list" : "Expand the rule list")
                .accessibilityLabel(rulesGroupsExpanded ? "Collapse rule groups" : "Expand rule groups")
            }
        } icon: {
            Image(systemName: Route.rules.symbolName)
        }
        .tag(SidebarSelection.route(.rules))
    }

    private func toggleRulesGroups() {
        withAnimation(.easeInOut(duration: 0.18)) {
            rulesGroupsExpanded.toggle()
        }
        if rulesGroupsExpanded, model.route != .rules {
            model.select(.rules)
            model.rulesScope = .all
        }
    }


    private var networkMonitorRow: some View {
        disclosureRow(.networkMonitor, count: model.connectionCount, expanded: $groupingsExpanded, noun: "groupings")
    }

    private var logsRow: some View {
        disclosureRow(.logs, count: 0, expanded: $logsExpanded, noun: "log topics")
    }

    private func disclosureRow(_ route: Route, count: Int, expanded: Binding<Bool>, noun: String) -> some View {
        Label {
            HStack(spacing: 6) {
                Text(route.title)
                Spacer(minLength: 4)
                if count > 0 { countText(count) }
                Button {
                    withAnimation(.easeInOut(duration: 0.18)) { expanded.wrappedValue.toggle() }
                    if expanded.wrappedValue, model.route != route { model.select(route) }
                } label: {
                    Image(systemName: expanded.wrappedValue ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 16, height: 16)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(expanded.wrappedValue ? "Hide the \(noun)" : "Show the \(noun)")
                .accessibilityLabel(expanded.wrappedValue ? "Collapse \(noun)" : "Expand \(noun)")
            }
        } icon: {
            Image(systemName: route.symbolName)
        }
        .tag(SidebarSelection.route(route))
    }

    @ViewBuilder
    private var groupingSubList: some View {
        ForEach(ConnectionGrouping.allCases.filter { $0 != .countries || model.settings.showLocations }) { grouping in
            Label(grouping == .flat ? "Ungrouped" : grouping.title, systemImage: grouping.symbolName)
                .padding(.leading, subListIndent)
                .help(grouping == .flat ? "List every connection on its own" : "Group connections by \(grouping.title.lowercased())")
                .tag(SidebarSelection.monitorGrouping(grouping))
        }
    }

    @ViewBuilder
    private var logsSubList: some View {
        ForEach(LogCategory.allCases) { category in
            Label(category == .all ? "All Logs" : category.title, systemImage: category.symbol)
                .padding(.leading, subListIndent)
                .tag(SidebarSelection.logCategory(category))
        }
    }


    private var applicationsRow: some View {
        Label {
            HStack(spacing: 6) {
                Text(Route.applications.title)
                Spacer(minLength: 4)
                Button {
                    withAnimation(.easeInOut(duration: 0.18)) { appGroupsExpanded.toggle() }
                    if appGroupsExpanded, model.route != .applications { model.select(.applications) }
                } label: {
                    Image(systemName: appGroupsExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 16, height: 16)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(appGroupsExpanded ? "Collapse application groups" : "Expand application groups")
            }
        } icon: {
            Image(systemName: Route.applications.symbolName)
        }
        .tag(SidebarSelection.route(.applications))
    }

    @ViewBuilder
    private var applicationsSubList: some View {
        Label("All Applications", systemImage: "square.grid.2x2")
            .padding(.leading, subListIndent)
            .tag(SidebarSelection.allApplications)

        ForEach(model.appGroups) { group in
            Label {
                HStack {
                    Text(group.name).lineLimit(1)
                    Spacer(minLength: 4)
                    countText(group.members.count)
                }
            } icon: {
                Image(systemName: "square.stack.3d.up")
            }
            .padding(.leading, subListIndent)
            .contextMenu {
                Button("Edit Group…", systemImage: "pencil") { editedAppGroup = EditedAppGroup(id: group.id) }
            }
            .listRowBackground(dropTarget == group.id ? Theme.accent.opacity(0.25) : Color.clear)
            .dropDestination(for: String.self) { payloads, _ in
                model.addApplications(AppDrag.ids(from: payloads), toGroup: group.id)
            } isTargeted: { targeted in
                if targeted { dropTarget = group.id } else if dropTarget == group.id { dropTarget = nil }
            }
            .tag(SidebarSelection.appGroup(group.id))
        }

        let apps = Array(Dictionary(model.connections.map { ($0.app.id, $0.app) }, uniquingKeysWith: { first, _ in first }).values)
        ForEach(AutomaticAppGroup.allCases, id: \.self) { group in
            let count = apps.filter(group.contains).count
            if count > 0 {
                Label {
                    HStack {
                        Text(group.title).lineLimit(1)
                        Spacer(minLength: 4)
                        countText(count)
                    }
                } icon: {
                    Image(systemName: group.symbolName)
                }
                .padding(.leading, subListIndent)
                .tag(SidebarSelection.appGroup(group.id))
            }
        }

        Button { beginGroupPrompt(.newAppGroup) } label: {
            Label("New Application Group", systemImage: "plus").font(.callout)
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, subListIndent)
    }


    private let subListIndent = Theme.Spacing.l

    private var sortedGroups: [RuleGroup] {
        model.groups.sorted { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.name < $1.name }
    }

    @ViewBuilder
    private var rulesSubList: some View {
        Label {
            HStack {
                Text("All Rules")
                Spacer()
                countText(model.rules.count)
            }
        } icon: {
            Image(systemName: "list.bullet.rectangle")
        }
        .padding(.leading, subListIndent)
        .dropDestination(for: String.self) { payloads, _ in
            model.automaticSeparator(draggedAs: RuleDrag.ids(from: payloads)) != nil
        }
        .tag(SidebarSelection.allRules)

        smartRow(.active)
        smartRow(.allowed)
        smartRow(.denied)
        smartRow(.broad)
        Divider()
        smartRow(.recentChanges)
        smartRow(.recentlyUsed)
        Divider()
        smartRow(.temporary)
            .draggable(RuleDrag.payload(RuleSeparator.Automatic.temporary.dragID))
        smartRow(.unapproved)
            .draggable(RuleDrag.payload(RuleSeparator.Automatic.unapproved.dragID))

        ForEach(sortedGroups) { group in
            groupRow(for: group)
                .tag(SidebarSelection.ruleGroup(group.id))
        }

        Button(action: { beginGroupPrompt(.new) }) {
            Label("New Rule Group", systemImage: "plus").font(.callout)
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, subListIndent)
        .help("Create a rule group")
    }

    private func smartRow(_ list: RuleSmartList) -> some View {
        Label {
            HStack {
                Text(list.title)
                Spacer()
                if list == .unapproved { unapprovedBadge }
            }
        } icon: {
            Image(systemName: list.symbolName).foregroundStyle(list.tint)
        }
        .help(list.help)
        .padding(.leading, subListIndent)
        .tag(SidebarSelection.smart(list))
    }

    @ViewBuilder
    private var unapprovedBadge: some View {
        let n = model.rules.filter(\.isUnapproved).count
        if n > 0 {
            Text("\(n)")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Theme.accent, in: Capsule())
                .accessibilityLabel("\(n) unapproved rules")
        }
    }

    private func groupRow(for group: RuleGroup) -> some View {
        Label {
            HStack(spacing: Theme.Spacing.s) {
                Text(group.name).lineLimit(1)
                Spacer(minLength: 4)
                countText(model.rules.filter { $0.groupID == group.id }.count)
                Toggle("Group enabled",
                       isOn: Binding(get: { group.isEnabled }, set: { model.setGroupEnabled(group.id, $0) }))
                    .labelsHidden().toggleStyle(.switch).controlSize(.mini)
                    .help(group.isEnabled ? "Turn this group off" : "Turn this group on")
            }
        } icon: {
            RoundedRectangle(cornerRadius: 3, style: .continuous)
                .fill(Theme.color(for: group.color))
                .frame(width: 9, height: 9)
                .accessibilityHidden(true)
        }
        .padding(.leading, subListIndent)
        .opacity(group.isEnabled ? 1 : 0.55)
        .padding(.vertical, 1)
        .listRowBackground(dropTarget == group.id ? Theme.accent.opacity(0.25) : Color.clear)
        .dropDestination(for: String.self) { payloads, _ in
            let ids = RuleDrag.ids(from: payloads)
            guard !ids.isEmpty else { return false }
            for id in ids { model.moveRule(id, toGroup: group.id) }
            return true
        } isTargeted: { targeted in
            if targeted { dropTarget = group.id } else if dropTarget == group.id { dropTarget = nil }
        }
        .draggable(RuleDrag.payload(group.id))
        .contextMenu {
            Button("Rename…", systemImage: "pencil") { beginGroupPrompt(.rename(group)) }
            if !model.ruleSeparators.isEmpty {
                let holder = model.ruleSeparators.first { $0.heldGroups.contains(group.id) }?.id
                Menu("Move to Separator", systemImage: "rectangle.split.1x2") {
                    ForEach(model.ruleSeparators.filter { $0.automatic == nil }) { separator in
                        Button(separator.name) { model.assignGroups([group.id], toSeparator: separator.id) }
                            .disabled(holder == separator.id)
                    }
                    Divider()
                    Button("No Separator") { model.assignGroups([group.id], toSeparator: nil) }.disabled(holder == nil)
                }
            }
            Menu("Color", systemImage: "paintpalette") {
                Picker("Color", selection: Binding(get: { group.color }, set: { color in
                    var g = group
                    g.color = color
                    model.updateGroup(g)
                })) {
                    ForEach(GroupColor.allCases, id: \.self) { Text($0.rawValue.capitalized).tag($0) }
                }
                .pickerStyle(.inline)
            }
            if model.isTopToBottom {
                Toggle("Keep at Bottom", systemImage: "arrow.down.to.line", isOn: Binding(get: { group.keepsAtBottom == true }, set: { keep in
                    var g = group
                    g.keepsAtBottom = keep ? true : nil
                    model.updateGroup(g)
                }))
            }
            Toggle("Only on This Mac", systemImage: "desktopcomputer", isOn: Binding(get: { group.machineID != nil }, set: { only in
                var g = group
                g.machineID = only ? model.settings.ruleSyncID : nil
                model.updateGroup(g)
            }))
            Button(group.isEnabled ? "Turn Off" : "Turn On", systemImage: "power") {
                model.setGroupEnabled(group.id, !group.isEnabled)
            }
            Divider()
            Button("Delete Group…", systemImage: "trash", role: .destructive) { groupToDelete = group }
        }
        .accessibilityElement(children: .contain)
    }

    private func countText(_ n: Int) -> some View {
        Text("\(n)").font(.caption).foregroundStyle(.secondary).tabularNumbers()
    }

    private func beginGroupPrompt(_ prompt: GroupPrompt) {
        if case .rename(let g) = prompt { groupNameDraft = g.name } else { groupNameDraft = "" }
        groupPrompt = prompt
    }

    private func commitGroupPrompt(_ prompt: GroupPrompt) {
        let name = groupNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        switch prompt {
        case .newAppGroup:
            let g = model.addAppGroup(name: name)
            model.applicationsGroupID = g.id
            editedAppGroup = EditedAppGroup(id: g.id)
        case .new:
            let g = model.addGroup(name: name, color: model.nextGroupColor)
            model.rulesScope = .group(g.id)
        case .rename(let g):
            guard var current = model.group(id: g.id) else { return }
            current.name = name
            model.updateGroup(current)
        }
    }

    private func row(_ route: Route, badge: Int = 0) -> some View {
        Label(route.title, systemImage: route.symbolName)
            .badge(badge)
            .tag(SidebarSelection.route(route))
    }
}

struct SidebarFooter: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        VStack(spacing: Theme.Spacing.s) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    LiveDot(isLive: model.status.isLive, pulses: false)
                    Text(model.statusText).font(.callout.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                }
                Text(model.statusSubtitle).font(.caption).foregroundStyle(.secondary).padding(.leading, 16)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.m)
            .background(Theme.cardBackground, in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous).strokeBorder(Theme.hairline.opacity(0.5)))
            .accessibilityElement(children: .combine)

            Button { openSettings() } label: {
                Label("Settings", systemImage: "gearshape").frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.plain)
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, 6)
        }
        .padding(Theme.Spacing.m)
        .background(.bar)
    }
}

#Preview("Sidebar") {
    SidebarView().environment(AppModel.preview).frame(width: 240, height: 600)
}