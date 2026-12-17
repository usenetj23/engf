import SwiftUI
import ENGFCore

struct ApplicationsScreen: View {
    @Environment(AppModel.self) private var model

    @State private var selection: Set<String> = []
    @State private var filter: ApplicationFilter = .all
    @State private var showInspector = true
    @State private var showGroups = false
    @State private var decision: AppDecisionRequest?

    var body: some View {
        let all = model.applications()
        let group = model.appGroups.first { $0.id == model.applicationsGroupID }
        let automatic = AutomaticAppGroup.allCases.first { $0.id == model.applicationsGroupID }
        let groupName = group?.name ?? automatic?.title
        let visible = model.searched(all).filter { group?.contains($0.app) ?? automatic?.contains($0.app) ?? true }
        let rows = makeRows(from: visible).filter { filter.includes($0) }
        let selected = selection.count == 1 ? all.first { selection.contains($0.id) } : nil
        let appsByID = Dictionary(all.map { ($0.id, $0.app) }, uniquingKeysWith: { first, _ in first })

        Group {
            if all.isEmpty {
                EmptyState("No Applications Yet", systemImage: "square.grid.2x2",
                           message: "Applications appear here the first time they use the network.")
            } else {
                table(rows, apps: appsByID)
                    .overlay {
                        if rows.isEmpty {
                            ContentUnavailableView {
                                Label("No Matching Applications", systemImage: "magnifyingglass")
                            } description: {
                                Text(model.searchText.isEmpty ? (groupName.map { "No application of “\($0)” is listed with this filter." } ?? "No application matches the “\(filter.title)” filter.") : "Nothing matches “\(model.searchText)”.")
                            } actions: {
                                if filter != .all || groupName != nil { Button("Show All Applications") { filter = .all; model.applicationsGroupID = nil } }
                            }
                        }
                    }
            }
        }
        .navigationTitle(groupName ?? Route.applications.title)
        .navigationSubtitle(subtitle(total: all.count, shown: rows.count))
        .toolbar {
            ToolbarItem(placement: .principal) {
                PillSegmented(selection: $filter, options: ApplicationFilter.allCases.map { ($0, $0.title) }, accessibilityLabel: "Filter applications")
            }
            ToolbarItemGroup(placement: .primaryAction) {
                Button { showGroups = true } label: { Label("Application Groups", systemImage: "square.stack.3d.up") }
                    .help("Create and edit application groups")
                Button { showInspector.toggle() } label: { Label("Inspector", systemImage: "sidebar.trailing") }
                    .help(showInspector ? "Hide Inspector" : "Show Inspector")
            }
        }
        .columnInspector(isPresented: $showInspector) {
            ApplicationInspector(app: selected, decision: $decision, showGroups: $showGroups)
        }
        .sheet(isPresented: $showGroups) { ApplicationGroupsSheet() }
        .confirmationDialog(decision.map { DecisionText.title($0) } ?? "", isPresented: decisionPresented,
                            titleVisibility: .visible, presenting: decision) { request in
            Button(DecisionText.button(request), role: request.action == .deny ? .destructive : nil) { apply(request) }
            Button("Cancel", role: .cancel) {}
        } message: { request in
            Text(DecisionText.message(request, model: model))
        }
    }

    private func table(_ rows: [ApplicationRow], apps: [String: AppIdentity]) -> some View {
        ListTable(rows, name: "applications", label: "Applications", columns: Self.columns(apps), fill: "application",
                  sortedBy: KeyPathComparator(\.lastActivity, order: .reverse), selection: $selection, allowsMultipleSelection: true,
                  drag: { AppDrag.payload($0.id) }, open: { _ in showInspector = true }) { ids in
            if !ids.isEmpty, !model.appGroups.isEmpty {
                Menu("Add to Group") {
                    ForEach(model.appGroups) { group in
                        Button(group.name) { model.addApplications(Array(ids), toGroup: group.id) }
                    }
                }
            }
            if ids.count == 1, let id = ids.first, let app = apps[id] {
                Button("Allow All Connections…", systemImage: "checkmark.circle") { decision = AppDecisionRequest(app: app, action: .allow) }
                Button("Deny All Connections…", systemImage: "minus.circle") { decision = AppDecisionRequest(app: app, action: .deny) }
                Divider()
                Button("New Rule for This App…", systemImage: "plus") { newRule(for: app) }
                Button("Show Connections in Network Monitor", systemImage: "waveform.path.ecg") {
                    model.navigate(to: .networkMonitor, search: app.name)
                }
                RecordingMenu(app: app)
                Button("Reveal in Finder", systemImage: "folder") { FinderReveal.reveal(path: app.path) }
                    .disabled(!FileManager.default.fileExists(atPath: app.path))
            }
        }
    }

    private static func columns(_ apps: [String: AppIdentity]) -> [OutlineColumn<ApplicationRow>] {
        func count(_ value: Int, _ color: NSColor) -> CellContent { .number(Formatting.count(value), color: value == 0 ? .secondaryLabelColor : color) }
        let allowed = NSColor(Theme.allowed), denied = NSColor(Theme.denied)
        return [
            OutlineColumn(id: "application", title: "Application", ideal: 220, min: 150, help: "An application that used the network", order: KeyPathComparator(\.name)) { row in
                CellContent(parts: (apps[row.id].map { [CellContent.icon($0, size: 20)] } ?? []) + [.text(row.name)] + (row.isLive ? [.dot(allowed)] : []),
                            help: row.name, label: row.isLive ? "\(row.name), active" : nil)
            },
            OutlineColumn(id: "signing", title: "Signing", ideal: 150, min: 100, order: KeyPathComparator(\.signingRank)) { row in
                CellContent(parts: [.symbol(row.signing.shieldSymbol, color: NSColor(row.signing.shieldColor)), .text(row.signing.shortLabel)], help: row.signing.summary, label: row.signing.summary)
            },
            OutlineColumn(id: "rules", title: "Rules", ideal: 54, isTrailing: true, order: KeyPathComparator(\.ruleCount)) { count($0.ruleCount, .labelColor) },
            OutlineColumn(id: "allowed", title: "Allowed", ideal: 72, min: 52, isTrailing: true, order: KeyPathComparator(\.allowed)) { count($0.allowed, allowed) },
            OutlineColumn(id: "denied", title: "Denied", ideal: 72, min: 52, isTrailing: true, order: KeyPathComparator(\.denied)) { count($0.denied, denied) },
            OutlineColumn(id: "sent", title: "Sent", ideal: 84, min: 60, isTrailing: true, order: KeyPathComparator(\.sent)) { .number(Formatting.bytes($0.sent), color: .secondaryLabelColor) },
            OutlineColumn(id: "received", title: "Received", ideal: 84, min: 64, isTrailing: true, order: KeyPathComparator(\.received)) { .number(Formatting.bytes($0.received), color: .secondaryLabelColor) },
            OutlineColumn(id: "lastActivity", title: "Last Activity", ideal: 100, min: 92, isTrailing: true, order: KeyPathComparator(\.lastActivity)) {
                .number($0.hasActivity ? Formatting.relativeTime(from: $0.lastActivity) : "Never", color: .secondaryLabelColor)
            },
        ]
    }

    private func makeRows(from summaries: [ApplicationSummary]) -> [ApplicationRow] {
        _ = model.tlsPostureRevision
        return summaries.map { s in
            let tls = model.tlsPosture.summary(for: s.id)
            return ApplicationRow(id: s.id, name: s.app.name, signing: s.app.signing, signingRank: s.app.signing.rank,
                           ruleCount: s.ruleCount, allowed: s.allowedCount, denied: s.deniedCount,
                           sent: s.bytesSent, received: s.bytesReceived,
                           lastActivity: s.lastSeen ?? .distantPast, hasActivity: s.lastSeen != nil, isLive: s.isLive,
                           offersOldTLS: tls?.offersLegacyTLS ?? false, lacksPostQuantum: tls?.lacksPostQuantum ?? false)
        }
    }

    private func subtitle(total: Int, shown: Int) -> String {
        let noun = total == 1 ? "application" : "applications"
        return shown == total ? "\(total) \(noun)" : "\(shown) of \(total) \(noun)"
    }

    private var decisionPresented: Binding<Bool> {
        Binding(get: { decision != nil }, set: { if !$0 { decision = nil } })
    }

    private func newRule(for app: AppIdentity) { model.presentNewRuleEditor(forApp: app) }

    private func apply(_ request: AppDecisionRequest) { model.setAppWideDecision(request.action, for: request.app) }
}

struct AppDecisionRequest: Identifiable, Hashable {
    var id = UUID()
    var app: AppIdentity
    var action: RuleAction
}

enum DecisionText {
    static func title(_ r: AppDecisionRequest) -> String {
        r.action == .deny ? "Deny all connections from \(r.app.name)?" : "Allow all connections from \(r.app.name)?"
    }
    static func button(_ r: AppDecisionRequest) -> String { r.action == .deny ? "Deny \(r.app.name)" : "Allow \(r.app.name)" }

    @MainActor static func message(_ r: AppDecisionRequest, model: AppModel) -> String {
        let cond = model.appWideCondition(for: r.app, action: r.action)
        let preview = Rule(action: r.action, condition: cond, groupID: model.defaultGroup?.id ?? UUID())
        let existing = model.appWideRule(for: r.app, action: r.action)
        let what = r.action == .deny
            ? "outgoing and incoming connections"
            : "outgoing connections (incoming connections still follow your profile)"
        var text = existing == nil
            ? "This adds the rule “\(preview.title())” for \(what). "
            : "This updates your existing rule for \(r.app.name) to “\(preview.title())” and turns it on. "
        text += "Rules that name a specific server or port still take precedence over it."
        return text
    }
}

#Preview("Applications") { ApplicationsScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
