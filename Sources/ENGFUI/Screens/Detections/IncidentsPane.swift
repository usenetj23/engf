import SwiftUI
import ENGFCore

struct IncidentsTable: View {
    @Environment(AppModel.self) private var model
    let incidents: [Incident]
    @Binding var selection: String?

    @State private var sortOrder = [KeyPathComparator(\Incident.last, order: .reverse)]

    var body: some View {
        Table(incidents.sorted(using: sortOrder), selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Incident", value: \.title) { Text($0.title).lineLimit(1) }.width(min: 200, ideal: 320)
            TableColumn("State") { row in
                Text(model.reviewLabel(of: row))
                    .foregroundStyle(model.reviewState(of: row) == .open ? .primary : .secondary)
            }
            .width(min: 70, ideal: 120)
            TableColumn("Confidence", value: \.confidence) { row in
                Text(row.confidence.title).foregroundStyle(IncidentStyle.color(row.confidence))
            }
            .width(80)
            TableColumn("Findings", value: \.findingCount) { Text(Formatting.count($0.findingCount)).monospacedDigit() }.width(60)
            TableColumn("First", value: \.first) { Text($0.first, format: .dateTime.month().day().hour().minute()) }.width(110)
            TableColumn("Last", value: \.last) { Text($0.last, format: .dateTime.month().day().hour().minute()) }.width(110)
        }
        .contextMenu(forSelectionType: String.self) { ids in
            let chosen = incidents.filter { ids.contains($0.id) }
            if !chosen.isEmpty { ReviewStateMenu { model.setReviewState($0, for: chosen) } }
        }
        .fitsColumns(help: DetectionColumnHelp.incidents) { _ in nil }
        .overlay {
            if incidents.isEmpty {
                ContentUnavailableView("No Incidents", systemImage: "exclamationmark.shield")
            }
        }
    }
}

enum IncidentStyle {
    static func color(_ confidence: IncidentConfidence) -> Color {
        switch confidence { case .low: .secondary; case .medium: .orange; case .high: .red }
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
                    VStack(alignment: .leading, spacing: 4) {
                        Text(finding.kind.title).font(.callout.weight(.semibold))
                        Text(finding.message).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        HStack {
                            Text(finding.occurredAt, format: .dateTime.month().day().hour().minute().second())
                                .font(.caption).foregroundStyle(.secondary)
                            Spacer()
                            ReviewStatePicker(finding: finding).labelsHidden()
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
