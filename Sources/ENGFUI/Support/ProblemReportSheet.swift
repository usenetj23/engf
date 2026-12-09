import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

struct ProblemReportSheet: View {
    @Environment(AppModel.self) private var model
    @State private var happened = ""
    @State private var diagnostics = ""
    @State private var names: [String] = []

    private let destinations = ReportDestinations.main

    private var redactedHappened: String { Redaction.apply(happened, names: names) }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text("Report a Problem").font(.title2.weight(.semibold))
            TextField("What happened", text: $happened, axis: .vertical).lineLimit(3...6)
            ScrollView {
                Text(diagnostics.isEmpty ? "Collecting…"
                     : happened.isEmpty ? diagnostics : "What happened: \(redactedHappened)\n\n\(diagnostics)")
                    .font(.egMonoSmall).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Theme.Spacing.s)
            }
            .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Button("Copy") { copy() }.disabled(diagnostics.isEmpty)
                Button("Save…") { save() }.disabled(diagnostics.isEmpty)
                Spacer()
                Button("Close") { model.isProblemReportShown = false }.keyboardShortcut(.cancelAction)
                if let base = destinations.issuesURL {
                    Button("Copy and Open GitHub Issue") { openIssue(base) }.buttonStyle(.borderedProminent)
                        .disabled(diagnostics.isEmpty)
                }
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: 640, height: 520)
        .task {
            names = await Task.detached { AppModel.ownNames() }.value
            diagnostics = await model.problemDiagnostics()
        }
    }

    private func copy() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(diagnostics, forType: .string)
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
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try Data(diagnostics.utf8).write(to: url, options: .atomic) }
        catch { model.fail("Can’t save the diagnostics", error.localizedDescription) }
    }
}
