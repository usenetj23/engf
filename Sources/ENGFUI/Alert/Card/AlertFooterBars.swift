import SwiftUI
import ENGFCore

struct AlertAnswerBar: View {
    let alert: PendingAlert
    let keysActive: Bool
    let commandKeyActive: Bool
    let onMoreOptions: () -> Void
    let scope: AlertDecision.ServerScope
    let onSimilar: () -> Void
    let onAnswer: (RuleAction) -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            link("More Options…", help: "Open the full rule editor", action: onMoreOptions)
            if let domain = AppModel.similarDomain(for: alert, scope: scope) {
                link("Allow Similar", help: "Allow \(alert.app.name) to \(domain) and its subdomains, with the Port, Remember and Notes choices above",
                     action: onSimilar)
            }
            Spacer()
            Button { onAnswer(.deny) } label: { answerLabel("Deny", symbol: "nosign") }
                .glassButton()
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .foregroundStyle(Theme.denied)
                .keyboardShortcut(commandKeyActive ? KeyboardShortcut("d", modifiers: .command) : nil)
                .help("Deny (⌘D)")
            Button { onAnswer(.allow) } label: { answerLabel("Allow", symbol: "checkmark") }
                .glassButton(prominent: true)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .keyboardShortcut(keysActive ? .defaultAction : nil)
                .help("Allow (Return)")
        }
        .background {
            Button("Deny") { onAnswer(.deny) }
                .keyboardShortcut(keysActive ? .cancelAction : nil)
                .opacity(0)
                .accessibilityHidden(true)
        }
    }

    private func answerLabel(_ title: String, symbol: String) -> some View {
        Label(title, systemImage: symbol).frame(minWidth: 76)
    }

    private func link(_ title: String, help: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .buttonStyle(.plain)
            .font(.callout.weight(.semibold))
            .foregroundStyle(Theme.accent)
            .help(help)
    }
}

struct AlertConfirmAllBar: View {
    let action: RuleAction
    let alerts: [PendingAlert]
    let onCancel: () -> Void
    let onConfirm: () -> Void

    var body: some View {
        let isAllow = action == .allow
        HStack(spacing: Theme.Spacing.s) {
            VStack(alignment: .leading, spacing: Theme.Spacing.line) {
                Text(isAllow ? "Allow all \(alerts.count) alerts?" : "Deny all \(alerts.count) alerts?")
                    .font(.callout.weight(.semibold))
                Text("\(AlertChoices.applicationsSummary(of: alerts)), each with the choices above")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: Theme.Spacing.s)
            AlertCancelButton(action: onCancel)
            Button(isAllow ? "Allow All" : "Deny All", action: onConfirm)
                .glassButton(prominent: true)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .tint(isAllow ? nil : Theme.denied)
        }
    }
}

struct AlertConfirmQuitBar: View {
    let appName: String
    let force: Bool
    let onCancel: () -> Void
    let onConfirm: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            Text(force ? "Force quit \(appName)? Unsaved work is lost." : "Quit \(appName)?")
                .font(.callout.weight(.semibold))
                .lineLimit(2)
            Spacer(minLength: Theme.Spacing.s)
            AlertCancelButton(action: onCancel)
            Button(force ? "Force Quit" : "Quit", action: onConfirm)
                .glassButton(prominent: true)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .tint(Theme.denied)
        }
    }
}

struct AlertConfirmDenyAndQuitBar: View {
    let appName: String
    let onCancel: () -> Void
    let onConfirm: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            Text("Deny this connection and quit \(appName)?")
                .font(.callout.weight(.semibold))
                .lineLimit(2)
            Spacer(minLength: Theme.Spacing.s)
            AlertCancelButton(action: onCancel)
            Button("Deny and Quit", action: onConfirm)
                .glassButton(prominent: true)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
                .tint(Theme.denied)
        }
    }
}

private struct AlertCancelButton: View {
    let action: () -> Void

    var body: some View {
        Button("Cancel", action: action)
            .glassButton()
            .buttonBorderShape(.capsule)
            .controlSize(.large)
            .keyboardShortcut(.cancelAction)
    }
}
