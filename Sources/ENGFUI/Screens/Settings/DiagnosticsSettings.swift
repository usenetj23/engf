import SwiftUI
import ENGFCore

struct DiagnosticsSettings: View {
    @Environment(AppModel.self) private var model
    @State private var running = false

    var body: some View {
        Form {
            Section(tr("Checks")) {
                ForEach(DiagnosticCheck.allCases, id: \.self) { check in
                    LabeledContent(check.title) {
                        HStack(spacing: Theme.Spacing.s) {
                            result(model.diagnostics[check])
                            if check == .prompt {
                                Button(tr("Show Test Prompt")) { model.showTestAlert() }
                                    .help(tr("Show a prompt like a real one. Answering it makes no rule and reaches no filter."))
                            }
                        }
                    }
                    .help(Self.resultHelp(check) + " " + tr("Run All Checks runs it again. Checks only read state and change no setting."))
                }
            }
            .settingsAnchor("Checks")
            Section {
                Button(running ? tr("Running…") : tr("Run All Checks")) {
                    running = true
                    Task {
                        await model.runDiagnostics()
                        running = false
                    }
                }
                .disabled(running)
                .help(tr("Run every check above. The checks look up example.com with your DNS resolver."))
            }
        }
        .formStyle(.grouped)
    }

    private static func resultHelp(_ check: DiagnosticCheck) -> String {
        switch check {
        case .prompt: tr("The result of the connection prompt check the last time it was run.")
        case .filter: tr("The result of the filter extension check the last time it was run.")
        case .lockdown: tr("The result of the lockdown decision check the last time it was run.")
        case .canary: tr("The result of the canary detection check the last time it was run.")
        case .honeyPort: tr("The result of the decoy port detection check the last time it was run.")
        case .dnsBlocking: tr("The result of the DNS blocking check the last time it was run.")
        case .systemDNS: tr("The result of the system name lookup check the last time it was run.")
        case .geolocation: tr("The result of the country database check the last time it was run.")
        case .networkOwners: tr("The result of the network database check the last time it was run.")
        case .audit: tr("The result of the audit log check the last time it was run.")
        }
    }

    @ViewBuilder private func result(_ outcome: DiagnosticOutcome?) -> some View {
        if let outcome {
            Label(outcome.detail, systemImage: outcome.passed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                .foregroundStyle(outcome.passed ? Theme.allowed : Theme.attention)
                .accessibilityLabel(outcome.passed ? tr("Passed: \(outcome.detail)") : tr("Failed: \(outcome.detail)"))
        } else {
            Text(tr("Not run")).foregroundStyle(.secondary)
        }
    }
}
