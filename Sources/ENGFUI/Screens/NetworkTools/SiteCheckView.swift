import SwiftUI
import ENGFCore

struct SiteCheckView: View {
    @Environment(AppModel.self) private var model
    @Bindable var check: SiteCheckModel

    var body: some View {
        VStack(spacing: 0) {
            controls
            ListTable(check.steps, name: "siteCheck", label: "Steps", columns: [
                OutlineColumn(id: "step", title: "Step", ideal: 130, min: 110, order: nil) { .text($0.kind.title) },
                OutlineColumn(id: "result", title: "Result", ideal: 80, min: 70, order: nil) { .text(label($0.outcome), color: NSColor(color($0.outcome))) },
                OutlineColumn(id: "detail", title: "Detail", ideal: 400, min: 160, order: nil) { .text($0.detail, help: $0.detail) },
                OutlineColumn(id: "time", title: "Time", ideal: 70, min: 60, help: "", order: nil) { .text(LatencyFormat.milliseconds($0.milliseconds)) },
            ], fill: "detail") { ids in
                Button("Copy Detail", systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(check.steps.filter { ids.contains($0.id) }.map(\.detail).joined(separator: "\n"), forType: .string)
                }
            }
            .overlay {
                if check.steps.isEmpty { ContentUnavailableView("No Host Checked", systemImage: "stethoscope") }
            }
            if let conclusion = check.conclusion {
                Divider()
                Text(conclusion)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Theme.Spacing.l)
            }
        }
    }

    private var controls: some View {
        HStack {
            TextField("Host", text: $check.host, prompt: Text("example.com"))
                .frame(maxWidth: 320)
                .disabled(check.isRunning)
                .onSubmit { check.run(model: model) }
                .help("The site to check: a host name or an address. Only this host is contacted, when you click Run")
            if !check.host.isEmpty, check.normalizedHost == nil {
                Text("Not a host name or address").foregroundStyle(Theme.denied)
            }
            Spacer()
            if check.isRunning {
                Button("Stop") { check.stop() }
                    .help("Stop the check")
            } else {
                Button("Run") { check.run(model: model) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(check.normalizedHost == nil)
                    .help("Ask what eNGF would do, look the host up in two ways, connect to ports 443 and 80, and read its TLS certificate")
            }
        }
        .padding(Theme.Spacing.l)
    }

    private func label(_ outcome: SiteCheckOutcome) -> String {
        switch outcome {
        case .passed: "Passed"
        case .warning: "Note"
        case .failed: "Failed"
        case .skipped: "Skipped"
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
