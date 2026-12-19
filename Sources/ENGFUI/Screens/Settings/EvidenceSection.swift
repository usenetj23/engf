import SwiftUI
import ENGFCore

struct EvidenceSection: View {
    @Environment(AppModel.self) private var model
    @State private var confirmDelete = false

    var body: some View {
        let detects = model.features.detection
        if detects || !model.evidenceFindingIDs.isEmpty {
            Section("Evidence") {
                if detects {
                    Toggle("Keep evidence for critical findings", isOn: model.setting(\.keepsEvidence))
                        .infoHelp("Keep up to 2 KB of the first bytes of a flow with a critical finding, encrypted, on this Mac only.",
                                  more: "When an inspection rule of the highest priority matches, or a finding becomes critical later while the filter still holds the flow (in its memory only, for two minutes), eNGF keeps up to 2 KB of the first bytes sent and received, with the time, program, addresses, ports, protocol and rule. The record is encrypted with a key in your Keychain, removed after the retention below, and never sent anywhere. A plain file exists only when you choose Export Evidence. Needs Identify protocols and Detect with inspection rules. Off by default.")
                    Picker("Keep evidence for", selection: model.setting(\.evidenceRetentionDays)) {
                        ForEach(Array(EvidencePolicy.retentionDays), id: \.self) { Text("\($0) \($0 == 1 ? "day" : "days")").tag($0) }
                }
                    .infoHelp("How long evidence is kept. All evidence together is also capped at 20 MB, oldest removed first.", more: "Evidence older than this is removed. Choose from 1 to 30 days. All evidence together is capped at 20 MB; when it is full the oldest records are removed first.")
                    }
                LabeledContent("Delete all evidence") {
                    Button("Delete…", role: .destructive) { confirmDelete = true }
                        .disabled(model.evidenceFindingIDs.isEmpty)
                        .help("Remove every stored record of evidence from this Mac")
            }
            .confirmationDialog("Delete all evidence?", isPresented: $confirmDelete) {
                Button("Delete", role: .destructive) { model.deleteAllEvidence() }
            }
            }
            .settingsAnchor("Evidence")
        }
    }
}
