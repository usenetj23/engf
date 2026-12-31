import SwiftUI
import ENGFCore

struct VirusTotalCard: View {
    @Environment(AppModel.self) private var model
    let text: String
    let connection: Connection?
    var isProgram = false
    @State private var expanded = false

    private var aiID: String { AppModel.virusTotalAIID(text) }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.virusTotalBusy.contains(text) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking VirusTotal…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.virusTotalReports[text] {
                reportBody(report)
            } else {
                Button(isProgram ? tr("Look Up at VirusTotal…") : tr("Check \(text)…"), systemImage: "shield.lefthalf.filled") { Task { _ = await model.checkAtVirusTotal(text) } }
            }
            if let problem = model.virusTotalProblems[text] {
                Text(problem).font(.caption).foregroundStyle(Theme.attention)
            }
        }
        .sheet(isPresented: $expanded) { VirusTotalSheet(initial: text, connection: connection) }
    }

    @ViewBuilder private func reportBody(_ report: VirusTotalReport) -> some View {
        if isProgram { Text("VirusTotal").font(.callout.weight(.semibold)) }
        HStack(spacing: Theme.Spacing.s) {
            if report.found {
                TagLabel(VirusTotalVerdict.title(report.status), tone: VirusTotalVerdict.tone(report.status))
                Text(tr("\(report.malicious) of \(report.malicious + report.suspicious + report.harmless + report.undetected) engines"))
                    .font(.callout).tabularNumbers()
            } else {
                Text(tr("No record at VirusTotal")).font(.callout)
            }
            Spacer()
            Button(tr("Show the Whole Answer"), systemImage: "magnifyingglass") { expanded = true }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless).help(tr("Show the whole answer"))
        }
        Text(text).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
        if let line = whereLine(report) { Text(line).font(.caption).foregroundStyle(.secondary) }
        if !report.flaggedBy.isEmpty {
            Text(report.flaggedBy.prefix(3).joined(separator: ", ")).font(.caption).foregroundStyle(Theme.attention)
        }
        aiBody(report)
        HStack {
            if model.aiConfigured, model.aiExplanation(for: aiID) == nil, !model.aiBusy(for: aiID) {
                Button(tr("Ask AI"), systemImage: "sparkles") { model.askAIAboutVirusTotal(report, connection: connection) }
            }
            Button(tr("Check again")) { Task { _ = await model.checkAtVirusTotal(text) } }
        }
        .controlSize(.small)
    }

    @ViewBuilder private func aiBody(_ report: VirusTotalReport) -> some View {
        if model.aiBusy(for: aiID) {
            HStack(spacing: Theme.Spacing.s) {
                ProgressView().controlSize(.small)
                Text(tr("Asking the model…")).font(.caption).foregroundStyle(.secondary)
            }
        } else if let answer = model.aiExplanation(for: aiID) {
            Text(answer).font(.callout).fixedSize(horizontal: false, vertical: true)
            if let rec = model.aiRecommendation(for: aiID) { AIRecommendationRow(rec: rec, connection: connection) }
        }
    }

    private func whereLine(_ report: VirusTotalReport) -> String? {
        let parts = [report.owner, report.country, report.registrar].compactMap { $0 }.filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }
}

enum VirusTotalVerdict {
    nonisolated static func title(_ status: ThreatIntelVerdict.Status) -> String {
        switch status { case .clean: tr("Clean"); case .suspicious: tr("Suspicious"); case .malicious: tr("Malicious"); case .error: tr("Error") }
    }

    static func tone(_ status: ThreatIntelVerdict.Status) -> TagLabel.Tone {
        switch status { case .clean: .success; case .suspicious: .warning; case .malicious, .error: .danger }
    }
}
