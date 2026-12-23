import SwiftUI
import ENGFCore

struct IncidentsTable: View {
    @Environment(AppModel.self) private var model
    let incidents: [Incident]
    @Binding var selection: String?

    var body: some View {
        ListTable(incidents, name: "incidents", label: "Incidents", columns: columns, fill: "incident", sortedBy: KeyPathComparator(\.last, order: .reverse),
                  selection: $selection.asSet()) { ids in
            let chosen = incidents.filter { ids.contains($0.id) }
            if !chosen.isEmpty { ReviewStateMenu { model.setReviewState($0, for: chosen) } }
        }
        .overlay {
            if incidents.isEmpty {
                ContentUnavailableView("No Incidents", systemImage: "exclamationmark.shield")
            }
        }
    }

    private var columns: [OutlineColumn<Incident>] {
        func column(_ id: String, _ title: String, _ ideal: CGFloat, min: CGFloat = 50, order: KeyPathComparator<Incident>?, _ content: @escaping (Incident) -> CellContent) -> OutlineColumn<Incident> {
            OutlineColumn(id: id, title: title, ideal: ideal, min: min, help: DetectionColumnHelp.incidents[title], order: order, content: content)
        }
        func day(_ date: Date) -> CellContent { .text(date.formatted(.dateTime.month().day().hour().minute())) }
        return [
            column("incident", "Incident", 320, min: 200, order: KeyPathComparator(\.title)) { .text($0.title, help: $0.title) },
            column("state", "State", 120, min: 70, order: nil) { .text(model.reviewLabel(of: $0), color: model.reviewState(of: $0) == .open ? .labelColor : .secondaryLabelColor) },
            column("confidence", "Confidence", 86, order: KeyPathComparator(\.confidence)) { .text($0.confidence.title, color: NSColor(IncidentStyle.color($0.confidence))) },
            column("findings", "Findings", 66, order: KeyPathComparator(\.findingCount)) { .text(Formatting.count($0.findingCount)) },
            column("first", "First", 120, order: KeyPathComparator(\.first)) { day($0.first) },
            column("last", "Last", 120, order: KeyPathComparator(\.last)) { day($0.last) },
        ]
    }
}

enum IncidentStyle {
    static func color(_ confidence: IncidentConfidence) -> Color {
        switch confidence { case .low: .secondary; case .medium: Theme.attention; case .high: Theme.problem }
    }
}

struct IncidentInspector: View {
    @Environment(AppModel.self) private var model
    let incident: Incident
    @State private var confirmBlock = false

    private var program: AppIdentity? { model.program(of: incident) }

    var body: some View {
        Form {
            Section(incident.title) {
                ReviewStatePicker(incident: incident)
                LabeledContent("Confidence") {
                    Text(incident.confidence.title).foregroundStyle(IncidentStyle.color(incident.confidence))
                }
                LabeledContent("First") { Text(incident.first, format: .dateTime.month().day().hour().minute()) }
                LabeledContent("Last") { Text(incident.last, format: .dateTime.month().day().hour().minute()) }
                if !incident.killChainFamilies.isEmpty {
                    LabeledContent("Kill chain") { Text(incident.killChainFamilies.joined(separator: ", ")) }
                }
            }
            if !incident.techniques.isEmpty {
                Section("MITRE ATT&CK") {
                    LabeledContent("Tactics") { Text(incident.tactics.joined(separator: ", ")) }
                    ForEach(incident.techniques) { technique in
                        if let url = technique.url { Link(technique.label, destination: url) } else { Text(technique.label) }
                    }
                }
            }
            Section("Timeline") {
                ForEach(incident.findings) { finding in
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text(finding.kind.title).font(.callout.weight(.semibold))
                        Text(finding.message).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        HStack {
                            Text(finding.occurredAt, format: .dateTime.month().day().hour().minute().second())
                                .font(.caption).foregroundStyle(.secondary)
                            Spacer()
                            ReviewStatePicker(finding: finding).labelsHidden().fixedSize()
                            Button("Show") { model.showSecurityAlertInMonitor(finding) }.buttonStyle(.link)
                        }
                    }
                }
            }
            Section { blockButton }
        }
        .formStyle(.grouped)
        .confirmationDialog(program.map { DecisionText.title(AppDecisionRequest(app: $0, action: .deny)) } ?? "",
                            isPresented: $confirmBlock, titleVisibility: .visible) {
            if let app = program {
                Button(DecisionText.button(AppDecisionRequest(app: app, action: .deny)), role: .destructive) {
                    model.setAppWideDecision(.deny, for: app)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            if let app = program { Text(DecisionText.message(AppDecisionRequest(app: app, action: .deny), model: model)) }
        }
    }

    @ViewBuilder private var blockButton: some View {
        switch incident.subject {
        case .program:
            Button("Block Program", systemImage: "minus.circle", role: .destructive) { confirmBlock = true }
                .disabled(program == nil)
                .help(program == nil
                      ? "eNGF has no connection of this program in its history, so it cannot name it in a rule"
                      : "Deny all connections of this program")
        case .host(let host):
            Button("Block Host", systemImage: "minus.circle", role: .destructive) { model.blockHost(of: incident) }
                .help("Deny \(host) for every program")
        }
    }
}
