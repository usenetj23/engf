import SwiftUI
import ENGFCore

struct SiteCheckView: View {
    @Environment(AppModel.self) private var model
    @Bindable var check: SiteCheckModel

    var body: some View {
        VStack(spacing: 0) {
            controls
            ListTable(check.steps, name: "siteCheck", label: tr("Steps"), columns: [
                OutlineColumn(id: "step", title: tr("Step"), ideal: 130, min: 110, order: nil) { .text($0.kind.title) },
                OutlineColumn(id: "result", title: tr("Result"), ideal: 80, min: 70, order: nil) { .text(label($0.outcome), color: NSColor(color($0.outcome))) },
                OutlineColumn(id: "detail", title: tr("Detail"), ideal: 400, min: 160, order: nil) { .text(shown($0.detail), help: shown($0.detail)) },
                OutlineColumn(id: "time", title: tr("Time"), ideal: 70, min: 60, help: "", order: nil) { .text(LatencyFormat.milliseconds($0.milliseconds)) },
            ], fill: "detail") { ids in
                Button(tr("Copy Detail"), systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(check.steps.filter { ids.contains($0.id) }.map { shown($0.detail) }.joined(separator: "\n"), forType: .string)
                }
            }
            .overlay {
                if check.steps.isEmpty { ContentUnavailableView(tr("No Host Checked"), systemImage: "stethoscope") }
            }
            if let conclusion = check.conclusion {
                Divider()
                Text(shown(conclusion))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Theme.Spacing.l)
            }
        }
    }

    private var controls: some View {
        HStack {
            TextField(tr("Host"), text: $check.host, prompt: Text(verbatim: "example.com"))
                .frame(maxWidth: 320)
                .disabled(check.isRunning)
                .onSubmit { check.run(model: model) }
                .help(tr("The site to check: a host name or an address. Only this host is contacted, when you click Run"))
            if !check.host.isEmpty, check.normalizedHost == nil {
                Text(tr("Not a host name or address")).foregroundStyle(Theme.denied)
            }
            Spacer()
            if check.isRunning {
                Button(tr("Stop")) { check.stop() }
                    .help(tr("Stop the check"))
            } else {
                Button(tr("Run")) { check.run(model: model) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(check.normalizedHost == nil)
                    .help(tr("Ask what eNGF would do, look the host up in two ways, connect to ports 443 and 80, and read its TLS certificate"))
            }
        }
        .padding(Theme.Spacing.l)
    }

    private func label(_ outcome: SiteCheckOutcome) -> String {
        switch outcome {
        case .passed: tr("Passed##site")
        case .warning: tr("Note##result")
        case .failed: tr("Failed##site")
        case .skipped: tr("Skipped")
        }
    }

    private func color(_ outcome: SiteCheckOutcome) -> Color {
        switch outcome {
        case .passed: Theme.allowed
        case .warning: Theme.attention
        case .failed: Theme.denied
        case .skipped: .secondary
        }
    }
}
