import SwiftUI
import ENGFCore

struct CaptureAdviceView: View {
    @Environment(AppModel.self) private var model
    let record: CaptureRecord
    let analysis: CaptureAnalysis
    @State private var note: String?

    var body: some View {
        let id = "pcap:\(record.path)"
        let apps = model.recordedApps()
        List {
            Section(tr("What to do")) {
                if analysis.advice.isEmpty {
                    Text(tr("Nothing in this capture calls for action.")).foregroundStyle(.secondary)
                }
                ForEach(analysis.advice) { advice in row(advice, apps: apps) }
                if let note { Text(note).foregroundStyle(.secondary) }
            }
            Section(tr("Signals")) {
                if analysis.signalLines.isEmpty { Text(tr("None found in this capture.")).foregroundStyle(.secondary) }
                ForEach(Array(analysis.signalLines.enumerated()), id: \.offset) { Text($0.element).textSelection(.enabled) }
            }
            let explanation = model.aiExplanation(for: id), ai = model.features.ai
            if ai || explanation != nil || model.aiBusy(for: id) {
                Section(tr("AI explanation")) {
                    if let explanation {
                        Text(explanation).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                    if model.aiBusy(for: id) {
                        ProgressView().controlSize(.small)
                    } else if ai {
                        Button(explanation == nil ? tr("Explain") : tr("Explain Again")) {
                            model.askAIAboutCapture(file: record.path, analysis: analysis)
                        }
                        .help(tr("Send a summary of this capture to the model set up in Settings. Packet text is left out when the model is not on this Mac"))
                    }
                }
            }
        }
    }

    private func row(_ advice: CaptureAdvice, apps: [String: AppIdentity]) -> some View {
        let app = advice.address.flatMap { address in advice.port.flatMap { apps["\(address)|\($0)"] } }
        return HStack(alignment: .top) {
            Image(systemName: advice.level == .act ? "exclamationmark.octagon.fill" : advice.level == .check ? "exclamationmark.triangle.fill" : "info.circle")
                .foregroundStyle(advice.level == .act ? Theme.problem : advice.level == .check ? Theme.attention : Color.secondary)
            VStack(alignment: .leading, spacing: 3) {
                Text(shown(advice.title)).font(.headline)
                Text(shown(advice.detail)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                if let app { Text(tr("App: \(app.name)")).foregroundStyle(.secondary) }
            }
            Spacer()
            if let address = advice.address {
                if advice.suggestsBlock, model.canAddCaptureRule(host: advice.host, address: address) {
                    Button(tr("Block")) {
                        if model.addCaptureRule(.deny, host: advice.host, address: address, port: advice.port) {
                            note = tr("Rule added for \(advice.host ?? address)")
                        }
                    }
                    .help(advice.port.map { tr("Add a deny rule for \(advice.host ?? address) on port \(String($0))") }
                          ?? tr("Add a deny rule for \(advice.host ?? address)"))
                }
                Menu(tr("More")) {
                    CaptureDestinationMenu(host: advice.host, address: address, port: advice.port, app: app) { note = $0 }
                }
                .fixedSize()
                .help(tr("Other rules for this destination"))
            }
        }
        .padding(.vertical, Theme.Spacing.listRow)
    }
}
