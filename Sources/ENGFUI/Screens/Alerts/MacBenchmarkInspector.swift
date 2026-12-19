import SwiftUI
import ENGFCore

struct MacBenchmarkInspector: View {
    @Environment(AppModel.self) private var model
    let report: MacBenchmarkReport
    let check: MacBenchmarkCheck

    var body: some View {
        let state = report.state(of: check)
        let reference = check.reference(for: report.benchmark)
        Form {
            Section(check.title) {
                LabeledContent("State") { TagLabel(state.title, tone: Self.tone(state)) }
                LabeledContent("Recommended", value: check.recommended)
                if let observed = report.results[check.id]?.observed, !observed.isEmpty {
                    LabeledContent("Found") { Text(observed).textSelection(.enabled).multilineTextAlignment(.trailing) }
                }
                if let reference { LabeledContent("Level", value: String(reference.level)) }
                if let pane = check.pane.flatMap(SystemSettingsPane.init(benchmarkPane:)) {
                    Button("Open Settings") { model.openSystemSettings(pane) }
                        .help("Open this setting in System Settings")
                }
            }
            Section("About This Setting") { paragraph(check.description) }
            Section("Why") { paragraph(check.why) }
            Section("How to Change It") { paragraph(check.change) }
            Section("References") {
                if let reference { LabeledContent(report.benchmark.name, value: reference.cis) }
                LabeledContent("NIST mSCP") {
                    Text(check.rules.joined(separator: "\n")).font(.callout.monospaced()).textSelection(.enabled).multilineTextAlignment(.trailing)
                }
                paragraph(LegalNotice.benchmarkSource).font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    private func paragraph(_ text: String) -> some View {
        Text(text).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
    }

    static func tone(_ state: MacBenchmarkState) -> TagLabel.Tone {
        switch state {
        case .pass: .success
        case .fail: .danger
        case .needsAdmin, .notReadable: .warning
        case .notApplicable, .manual: .neutral
        }
    }
}
