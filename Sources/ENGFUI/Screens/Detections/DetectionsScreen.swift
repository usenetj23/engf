import SwiftUI
import ENGFCore

struct DetectionsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection = Set<SecurityAlertKind>()
    @State private var showInspector = true
    @State private var filter = DetectionFilter.all
    @State private var sortOrder = [KeyPathComparator(\DetectionRow.found, order: .reverse)]

    private var rows: [DetectionRow] {
        let counts = Dictionary(grouping: model.securityAlerts, by: \.kind).mapValues(\.count)
        let open = Dictionary(grouping: model.openSecurityAlerts, by: \.kind).mapValues(\.count)
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        return SecurityAlertKind.allCases
            .filter { needle.isEmpty || $0.title.localizedCaseInsensitiveContains(needle) }
            .map { DetectionRow(kind: $0, title: $0.title, isOn: model.isDetectionEnabled($0),
                                policy: model.detectionPolicy(for: $0), found: counts[$0] ?? 0,
                                open: open[$0] ?? 0) }
            .filter(filter.includes)
            .sorted(using: sortOrder + [KeyPathComparator(\DetectionRow.title)])
    }

    var body: some SwiftUI.View {
        findingsTable
        .navigationTitle(Route.detections.title)
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem { filterMenu }
            ToolbarItem {
                Button("Incidents", systemImage: "exclamationmark.shield") { model.navigate(to: .incidents) }
                    .help("Show the findings grouped by program or host")
            }
            if model.settings.webhookURL.isEmpty {
                ToolbarItem {
                    Button("Set Up Webhook", systemImage: "exclamationmark.triangle") { model.openSettings(tab: .alerts) }
                        .help("No webhook is set, so the Webhook column sends nothing. Opens Settings, Alerts, where the webhook address is entered")
                }
            }
            ToolbarItem {
                Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                    .help("Show or hide what the selected detection means and found")
            }
        }
        .columnInspector(isPresented: $showInspector, width: InspectorWidth(ideal: 340, max: 480)) {
            inspector
        }
    }

    private var filterMenu: some SwiftUI.View {
        Picker("Show", selection: $filter) {
            ForEach(DetectionFilter.allCases) { Text($0.title).tag($0) }
        }
        .pickerStyle(.menu)
        .help("Show only some detections. Select several rows and right click them to change them together")
    }

    private var subtitle: String {
        let base = model.securityAlerts.count == 1 ? "1 finding" : "\(model.securityAlerts.count) findings"
        return selection.count > 1 ? "\(base), \(selection.count) detections selected" : base
    }

    private var findingsTable: some SwiftUI.View {
        let rows = rows
        return Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Detection", value: \.title) { Text($0.title) }.width(min: 140, ideal: 200)
            TableColumn("On", value: \.onSort) { row in
                Toggle("On", isOn: Binding(get: { model.isDetectionEnabled(row.kind) },
                                           set: { model.setDetectionEnabled(row.kind, $0) }))
                    .labelsHidden()
            }
            .width(40)
            TableColumn("Priority", value: \.prioritySort) { row in
                Picker("Priority", selection: policy(row.kind, \.priority)) {
                    Text("Automatic").tag(AlertSeverity?.none)
                    ForEach(AlertSeverity.allCases, id: \.self) { Text($0.title).tag(Optional($0)) }
                }
                .labelsHidden()
            }
            .width(110)
            TableColumn("Block Host", value: \.blockSort) { row in
                if row.canBlockHost {
                    Picker("Block Host", selection: policy(row.kind, \.block)) {
                        ForEach(DetectionPolicy.Block.allCases, id: \.self) { Text(Self.title(of: $0)).tag($0) }
                    }
                    .labelsHidden()
                }
            }
            .width(110)
            TableColumn("Notify", value: \.notifySort) { row in
                Toggle("Notify", isOn: policy(row.kind, \.notify)).labelsHidden()
            }
            .width(50)
            TableColumn("Webhook", value: \.webhookSort) { row in
                Toggle("Webhook", isOn: policy(row.kind, \.webhook)).labelsHidden()
            }
            .width(65)
            TableColumn("Found", value: \.found) { Text($0.found == 0 ? "" : Formatting.count($0.found)).monospacedDigit() }
                .width(60)
            TableColumn("Open", value: \.open) { Text($0.open == 0 ? "" : Formatting.count($0.open)).monospacedDigit() }
                .width(50)
        }
        .contextMenu(forSelectionType: SecurityAlertKind.self) { kinds in
            DetectionBulkMenu(kinds: kinds)
        }
        .fitsColumns(help: DetectionColumnHelp.findings) { _ in nil }
        .overlay {
            if rows.isEmpty { ContentUnavailableView("No Detections", systemImage: "line.3.horizontal.decrease.circle") }
        }
    }

    static func title(of block: DetectionPolicy.Block) -> String {
        switch block { case .none: "No"; case .day: "24 Hours"; case .forever: "Forever" }
    }

    private func policy<Value>(_ kind: SecurityAlertKind, _ key: WritableKeyPath<DetectionPolicy, Value>) -> Binding<Value> {
        Binding(get: { model.detectionPolicy(for: kind)[keyPath: key] },
                set: { value in
                    var changed = model.detectionPolicy(for: kind)
                    changed[keyPath: key] = value
                    model.setDetectionPolicy(changed, for: kind)
                })
    }

    @ViewBuilder private var inspector: some SwiftUI.View {
        if selection.count == 1, let kind = selection.first {
            DetectionInspector(kind: kind)
        } else if selection.count > 1 {
            ContentUnavailableView("\(selection.count) Detections Selected", systemImage: "checklist",
                                   description: Text("Right click the selection to change them together."))
        } else {
            ContentUnavailableView("No Detection Selected", systemImage: "sidebar.trailing")
        }
    }
}

private struct DetectionInspector: View {
    @Environment(AppModel.self) private var model
    let kind: SecurityAlertKind

    var body: some View {
        let found = model.securityAlerts.filter { $0.kind == kind }
        Form {
            Section(kind.title) {
                Text(kind.builtInExplanation).fixedSize(horizontal: false, vertical: true)
            }
            if !kind.attackTechniques.isEmpty {
                Section("MITRE ATT&CK") { AttackTechniqueLinks(kind: kind) }
            }
            Section("Findings") {
                if found.isEmpty { Text("None right now.").foregroundStyle(.secondary) }
                ForEach(found.prefix(50)) { finding in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(finding.message).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        HStack {
                            Text(finding.occurredAt, format: .dateTime.month().day().hour().minute())
                                .font(.caption).foregroundStyle(.secondary)
                            Spacer()
                            ReviewStatePicker(finding: finding).labelsHidden()
                            Button("Show") { model.showSecurityAlertInMonitor(finding) }
                            EvidenceView(findingID: finding.id)
                            if IPAddress(finding.entity) != nil {
                                Button("Capture…") { model.draftCapture(host: finding.entity) }
                            }
                        }
                        .buttonStyle(.link)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }
}

private struct DetectionBulkMenu: View {
    @Environment(AppModel.self) private var model
    let kinds: Set<SecurityAlertKind>

    var body: some View {
        if !kinds.isEmpty {
            Button("Switch On") { kinds.forEach { model.setDetectionEnabled($0, true) } }
            Button("Switch Off") { kinds.forEach { model.setDetectionEnabled($0, false) } }
            Divider()
            Menu("Priority") {
                Button("Automatic") { change { $0.priority = nil } }
                ForEach(AlertSeverity.allCases, id: \.self) { severity in
                    Button(severity.title) { change { $0.priority = severity } }
                }
            }
            if kinds.contains(where: \.entityIsHost) {
                Menu("Block Host") {
                    ForEach(DetectionPolicy.Block.allCases, id: \.self) { block in
                        Button(DetectionsScreen.title(of: block)) { change(onlyHosts: true) { $0.block = block } }
                    }
                }
            }
            Divider()
            Button("Notify On") { change { $0.notify = true } }
            Button("Notify Off") { change { $0.notify = false } }
            Button("Webhook On") { change { $0.webhook = true } }
            Button("Webhook Off") { change { $0.webhook = false } }
        }
    }

    private func change(onlyHosts: Bool = false, _ edit: (inout DetectionPolicy) -> Void) {
        for kind in kinds where !onlyHosts || kind.entityIsHost {
            var policy = model.detectionPolicy(for: kind)
            edit(&policy)
            model.setDetectionPolicy(policy, for: kind)
        }
    }
}
