import SwiftUI
import AppKit
import ENGFCore

struct VirusTotalSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var input: String
    let connection: Connection?

    init(initial: String = "", connection: Connection? = nil) {
        _input = State(initialValue: initial)
        self.connection = connection
    }

    private var target: VirusTotalReport.Target? { VirusTotalReport.Target.detect(input) }
    private var report: VirusTotalReport? { target.flatMap { model.virusTotalReports[$0.text] } }
    private var busy: Bool { target.map { model.virusTotalBusy.contains($0.text) } ?? false }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(tr("Check at VirusTotal")).font(.headline)
            if model.features.virusTotal {
                HStack {
                    TextField(tr("Address, domain, URL or SHA-256"), text: $input, prompt: Text(tr("example.com, 8.8.8.8 or https://example.com/path")))
                        .textFieldStyle(.roundedBorder).font(.egMono).autocorrectionDisabled()
                        .onSubmit(check)
                    Button(tr("Check"), action: check)
                        .disabled(target == nil || busy)
                }
            } else {
                ContentUnavailableView {
                    Label(tr("VirusTotal Is Not Set Up"), systemImage: "key")
                } actions: {
                    Button(tr("Open Settings")) { model.openSettingsWindow() }
                }
            }
            if busy { ProgressView().controlSize(.small) }
            if let target, let problem = model.virusTotalProblems[target.text] {
                Text(problem).foregroundStyle(Theme.attention).fixedSize(horizontal: false, vertical: true)
            }
            if let report {
                ScrollView { reportView(report).padding(.bottom, Theme.Spacing.s) }
            }
            Spacer(minLength: 0)
            HStack {
                if let report, let page = report.target.pageURL {
                    Button(tr("Open at VirusTotal"), systemImage: "safari") { NSWorkspace.shared.open(page) }
                }
                if let report, model.aiConfigured, !model.aiBusy(for: AppModel.virusTotalAIID(report.target.text)) {
                    Button(model.aiExplanation(for: AppModel.virusTotalAIID(report.target.text)) == nil ? tr("Ask AI") : tr("Ask AI again"), systemImage: "sparkles") {
                        model.clearAIExplanation(for: AppModel.virusTotalAIID(report.target.text))
                        model.askAIAboutVirusTotal(report, connection: connection)
                    }
                }
                Spacer()
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(Theme.Spacing.l)
        .sheetFrame(width: Theme.Sheet.medium)
    }

    @ViewBuilder private func reportView(_ report: VirusTotalReport) -> some View {
        let aiID = AppModel.virusTotalAIID(report.target.text)
        Form {
            Section(report.target.kind) {
                Text(report.target.text).font(.egMono).textSelection(.enabled).lineLimit(3)
                if !report.found {
                    Text(tr("VirusTotal has no record of it. That does not mean it is safe."))
                } else {
                    LabeledContent(tr("Verdict")) { TagLabel(VirusTotalVerdict.title(report.status), tone: VirusTotalVerdict.tone(report.status)) }
                    LabeledContent(tr("Malicious"), value: "\(report.malicious)")
                    LabeledContent(tr("Suspicious"), value: "\(report.suspicious)")
                    LabeledContent(tr("Harmless"), value: "\(report.harmless)")
                    LabeledContent(tr("Undetected"), value: "\(report.undetected)")
                    if let reputation = report.reputation {
                        LabeledContent(tr("Reputation"), value: tr("\(reputation) (\(report.communityMalicious) malicious votes, \(report.communityHarmless) harmless)"))
                    }
                    if let owner = report.owner { LabeledContent(tr("Network owner"), value: owner + (report.asn.map { ", AS\($0)" } ?? "")) }
                    if let network = report.network { LabeledContent(tr("Network"), value: network) }
                    if let country = report.country { LabeledContent(tr("Country"), value: country) }
                    if let registrar = report.registrar { LabeledContent(tr("Registrar"), value: registrar) }
                    if let created = report.created { LabeledContent(tr("Created")) { Text(created, format: .dateTime.year().month().day()) } }
                    if let name = report.fileName { LabeledContent(tr("File name"), value: name) }
                    if let label = report.threatLabel { LabeledContent(tr("Threat label"), value: label) }
                    if let title = report.title { LabeledContent(tr("Page title"), value: title) }
                    if let end = report.finalURL, end != report.target.text { LabeledContent(tr("Ends at"), value: end) }
                    if !report.categories.isEmpty { LabeledContent(tr("Categories"), value: report.categories.joined(separator: ", ")) }
                    if !report.tags.isEmpty { LabeledContent(tr("Tags"), value: report.tags.joined(separator: ", ")) }
                    if let date = report.lastAnalysis { LabeledContent(tr("Last analysis")) { Text(date, format: .dateTime.year().month().day().hour().minute()) } }
                }
            }
            if !report.flaggedBy.isEmpty {
                Section(tr("Flagged by")) {
                    ForEach(report.flaggedBy, id: \.self) { Text($0).font(.callout) }
                }
            }
            if model.aiBusy(for: aiID) || model.aiExplanation(for: aiID) != nil {
                Section(tr("AI Explanation")) {
                    if model.aiBusy(for: aiID) {
                        ProgressView().controlSize(.small)
                    } else if let answer = model.aiExplanation(for: aiID) {
                        Text(answer).font(.callout).fixedSize(horizontal: false, vertical: true)
                        if let rec = model.aiRecommendation(for: aiID) { AIRecommendationRow(rec: rec, connection: connection) }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .tabularNumbers()
        .scrollDisabled(true)
        .frame(minHeight: 420)
    }

    private func check() {
        guard let target else { return }
        Task { _ = await model.checkAtVirusTotal(target.text) }
    }
}
