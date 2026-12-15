import SwiftUI
import ENGFCore

struct SiteCheckView: View {
    @Environment(AppModel.self) private var model
    @Bindable var check: SiteCheckModel

    var body: some View {
        VStack(spacing: 0) {
            controls
            Table(check.steps) {
                TableColumn("Step") { Text($0.kind.title) }
                    .width(min: 110, ideal: 130)
                TableColumn("Result") { step in
                    Text(label(step.outcome)).foregroundStyle(color(step.outcome))
                }
                .width(min: 70, ideal: 80)
                TableColumn("Detail") { Text($0.detail).textSelection(.enabled) }
                TableColumn("Time") { step in
                    Text(LatencyFormat.milliseconds(step.milliseconds)).tabularNumbers()
                }
                .width(min: 60, ideal: 70)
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
