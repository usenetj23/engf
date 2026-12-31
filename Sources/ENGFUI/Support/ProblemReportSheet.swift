import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

struct ProblemReportSheet: View {
    @Environment(AppModel.self) private var model
    @State private var happened = ""
    @State private var diagnostics = ""
    @State private var names: [String] = []
    @State private var chosen = Set(ReportExtra.allCases.filter(\.startsOn))
    @State private var extras: [ReportExtra: String] = [:]

    private let destinations = ReportDestinations.main

    private var isReady: Bool { !diagnostics.isEmpty && chosen.allSatisfy { extras[$0] != nil } }

    private var fullText: String {
        guard !diagnostics.isEmpty else { return "" }
        let parts = ReportExtra.allCases.filter(chosen.contains).map { extras[$0] ?? tr("\($0.title): collecting…") }
        return ([diagnostics] + parts).joined(separator: "\n\n")
    }

    private var redactedHappened: String { Redaction.apply(happened, names: names) }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(tr("Report a Problem")).font(.title2.weight(.semibold))
            TextField(tr("What happened"), text: $happened, axis: .vertical).lineLimit(3...6)
            HStack {
                ForEach(ReportExtra.allCases) { extra in
                    Toggle(extra.title, isOn: Binding(get: { chosen.contains(extra) }, set: { on in
                        if on { chosen.insert(extra) } else { chosen.remove(extra) }
                    }))
                    .help(extra.help)
                }
                Spacer()
            }
            ScrollView {
                Text(diagnostics.isEmpty ? tr("Collecting…")
                     : happened.isEmpty ? fullText : tr("What happened: \(redactedHappened)") + "\n\n" + fullText)
                    .font(.egMonoSmall).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Theme.Spacing.s)
            }
            .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: Theme.Radius.small))
            HStack {
                Button(tr("Copy")) { copy() }.disabled(!isReady)
                Button(tr("Save…")) { save() }.disabled(!isReady)
                Spacer()
                Button(tr("Close")) { model.isProblemReportShown = false }.keyboardShortcut(.cancelAction)
                if let base = destinations.issuesURL {
                    Button(tr("Copy and Open GitHub Issue")) { openIssue(base) }.buttonStyle(.borderedProminent)
                        .disabled(!isReady)
                }
            }
        }
        .padding(Theme.Spacing.l)
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 520)
        .task {
            names = await Task.detached { AppModel.ownNames() }.value
            diagnostics = await model.problemDiagnostics()
        }
        .task(id: chosen) {
            for extra in ReportExtra.allCases where chosen.contains(extra) && extras[extra] == nil {
                extras[extra] = await model.reportExtra(extra)
            }
        }
    }

    private func copy() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(fullText, forType: .string)
    }

    private func openIssue(_ base: URL) {
        copy()
        var report = ProblemReport.current(status: model.status, mode: model.mode)
        report.happened = redactedHappened
        if let url = report.issueURL(base: base) { NSWorkspace.shared.open(url) }
    }

    private func save() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "eNGF diagnostics.txt"
        panel.allowedContentTypes = [.plainText]
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        do { try Data(fullText.utf8).write(to: url, options: .atomic) }
        catch { model.fail(tr("Can’t save the diagnostics"), error.localizedDescription) }
    }
}
