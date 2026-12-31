import SwiftUI
import AppKit
import ENGFCore

struct EvidenceView: View {
    @Environment(AppModel.self) private var model
    let findingID: String
    @State private var records: [FindingEvidence] = []
    @State private var shown: FindingEvidence?

    var body: some View {
        Group {
            if model.evidenceFindingIDs.contains(findingID) {
                Button(tr("Evidence…")) { shown = records.first }
                    .disabled(records.isEmpty)
                    .help(tr("Show the first bytes kept for this finding"))
            } else if let gap = model.evidenceGaps[findingID] {
                Text(tr("No evidence")).foregroundStyle(.secondary).help(gap.gap.text)
            }
        }
        .task(id: model.evidenceFindingIDs.contains(findingID)) {
            records = model.evidenceFindingIDs.contains(findingID) ? await model.evidence(forFinding: findingID) : []
        }
        .sheet(item: $shown) { EvidenceSheet(evidence: $0) }
    }
}

private struct EvidenceSheet: View {
    @Environment(\.dismiss) private var dismiss
    let evidence: FindingEvidence

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(tr("\(evidence.process) to \(evidence.host) port \(String(evidence.remotePort))")).font(.headline)
            Text(evidence.at, format: .dateTime.year().month().day().hour().minute().second()).foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                    block(tr("Sent, \(evidence.outbound.count) bytes"), evidence.outbound)
                    block(tr("Received, \(evidence.inbound.count) bytes"), evidence.inbound)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Button(tr("Export Evidence…")) { export() }
                    .help(tr("Save a plain text file with these bytes. The stored copy stays encrypted."))
                Spacer()
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(Theme.Spacing.sheet)
        .frame(minWidth: 640, minHeight: 420)
    }

    private func block(_ title: String, _ data: Data) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(title).font(.subheadline.weight(.semibold))
            if data.isEmpty {
                Text(tr("None")).foregroundStyle(.secondary)
            } else {
                Text(FindingEvidence.hexDump(data))
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            }
        }
    }

    private func export() {
        let panel = NSSavePanel()
        panel.title = tr("Export Evidence")
        panel.nameFieldStringValue = "eNGF Evidence.txt"
        panel.allowedContentTypes = [.plainText]
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        try? Data(evidence.exportText.utf8).write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
