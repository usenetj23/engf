import SwiftUI
import ENGFCore

struct DetectionsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var selection = Set<SecurityAlertKind>()
    @State private var showInspector = true
    @State private var filter = DetectionFilter.all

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
            .sorted(using: KeyPathComparator(\DetectionRow.title))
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
        .columnInspector(isPresented: $showInspector, width: .wide) {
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
        func column(_ id: String, _ title: String, _ ideal: CGFloat, isAvailable: Bool = true, order: KeyPathComparator<DetectionRow>,
                    _ content: @escaping (DetectionRow) -> CellContent) -> OutlineColumn<DetectionRow> {
            OutlineColumn(id: id, title: title, ideal: ideal, isAvailable: isAvailable, help: DetectionColumnHelp.findings[title], order: order, content: content)
        }
        return ListTable(rows, name: "detections", label: "Detections", columns: [
            column("detection", "Detection", 240, order: KeyPathComparator(\.title)) { .text($0.title, help: $0.title) },
            column("on", "On", 40, order: KeyPathComparator(\.onSort)) { .checkbox($0.isOn, .init(id: "on", label: "On")) },
            column("priority", "Priority", 84, order: KeyPathComparator(\.prioritySort)) {
                CellContent(parts: [.choice($0.policy.priority?.title ?? "Automatic", .init(id: "priority", label: "Choose priority"))])
            },
            column("block", "Block Host", 84, order: KeyPathComparator(\.blockSort)) {
                CellContent(parts: $0.canBlockHost ? [.choice(Self.title(of: $0.policy.block), .init(id: "block", label: "Choose whether to block the host"))] : [])
            },
            column("notify", "Notify", 54, order: KeyPathComparator(\.notifySort)) { .checkbox($0.policy.notify, .init(id: "notify", label: "Notify")) },
            column("webhook", "Webhook", 70, isAvailable: model.features.webhook, order: KeyPathComparator(\.webhookSort)) { .checkbox($0.policy.webhook, .init(id: "webhook", label: "Webhook")) },
            column("capture", "Capture", 60, order: KeyPathComparator(\.captureSort)) {
                CellContent(parts: $0.canBlockHost ? CellContent.checkbox($0.policy.capture, .init(id: "capture", label: "Capture")).parts : [])
            },
            column("found", "Found", 58, order: KeyPathComparator(\.found)) { .text($0.found == 0 ? "" : Formatting.count($0.found)) },
            column("open", "Open", 54, order: KeyPathComparator(\.open)) { .text($0.open == 0 ? "" : Formatting.count($0.open)) },
        ], fill: "detection", sortedBy: KeyPathComparator(\.found, order: .reverse), selection: $selection, allowsMultipleSelection: true, perform: change) { kinds in
            DetectionBulkMenu(kinds: kinds)
        }
        .overlay {
            if rows.isEmpty { ContentUnavailableView("No Detections", systemImage: "line.3.horizontal.decrease.circle") }
        }
    }

    static func title(of block: DetectionPolicy.Block) -> String {
        switch block { case .none: "No"; case .day: "24 Hours"; case .forever: "Forever" }
    }

    private func change(_ action: String, of row: DetectionRow) {
        let kind = row.kind
        func set(_ edit: (inout DetectionPolicy) -> Void) {
            var policy = model.detectionPolicy(for: kind)
            edit(&policy)
            model.setDetectionPolicy(policy, for: kind)
        }
        switch action {
        case "on": model.setDetectionEnabled(kind, !model.isDetectionEnabled(kind))
        case "notify": set { $0.notify.toggle() }
        case "webhook": set { $0.webhook.toggle() }
        case "capture": set { $0.capture.toggle() }
        case "priority":
            CellMenu.show(Picker("Priority", selection: Binding(get: { row.policy.priority }, set: { value in set { $0.priority = value } })) {
                Text("Automatic").tag(AlertSeverity?.none)
                ForEach(AlertSeverity.allCases, id: \.self) { Text($0.title).tag(Optional($0)) }
            }.pickerStyle(.inline).labelsHidden(), model)
        case "block":
            CellMenu.show(Picker("Block Host", selection: Binding(get: { row.policy.block }, set: { value in set { $0.block = value } })) {
                ForEach(DetectionPolicy.Block.allCases, id: \.self) { Text(Self.title(of: $0)).tag($0) }
            }.pickerStyle(.inline).labelsHidden(), model)
        default: break
        }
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
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text(finding.message).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        HStack {
                            Text(finding.occurredAt, format: .dateTime.month().day().hour().minute())
                                .font(.caption).foregroundStyle(.secondary)
                            Spacer()
                            ReviewStatePicker(finding: finding).labelsHidden().fixedSize()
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
            if kinds.contains(where: \.entityIsHost) {
                Button("Capture On") { change(onlyHosts: true) { $0.capture = true } }
                Button("Capture Off") { change(onlyHosts: true) { $0.capture = false } }
            }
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
