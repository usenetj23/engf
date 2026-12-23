import SwiftUI
import ENGFCore

struct BlockedConnectionRow: View {
    @Environment(AppModel.self) private var model
    let connection: Connection
    let now: Date
    let allow: () -> Void
    @State private var isShowingConditions = false

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            details
            Spacer(minLength: Theme.Spacing.s)
            conditionsButton
            if let cause = Self.cause(of: connection.verdict) {
                pill("Show Why") { showCause() }
                    .help(cause == .rule ? "Open the rule that denied it" : "Open the blocklist that denied it")
            }
            pill("Allow", action: allow)
                .accessibilityLabel("Allow " + connection.app.name + " to connect to " + connection.endpoint.displayHost)
        }
        .padding(.vertical, Theme.Spacing.xxs)
        .accessibilityElement(children: .contain)
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            Text(connection.endpoint.displayHost)
                .font(.callout.weight(.medium))
                .lineLimit(1)
                .truncationMode(.middle)
            Text(Self.whereAndWhen(connection, now: now))
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Text(connection.verdict.reason)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            if model.aiConfigured {
                BlockedConnectionExplanation(connection: connection)
            }
        }
    }

    private var conditionsButton: some View {
        pill("Conditions") { isShowingConditions = true }
            .help("Which conditions of the rules for this connection are met")
            .popover(isPresented: $isShowingConditions, arrowEdge: .bottom) {
                Form { RuleConditionsSection(connection: connection, showsEmpty: true) }
                    .formStyle(.grouped)
                    .popoverFrame(width: 380, maxHeight: 420)
                    .environment(model)
            }
    }

    private func pill(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.small)
    }

    enum Cause { case rule, blocklist }

    static func cause(of verdict: Verdict) -> Cause? {
        if verdict.matchedRuleID != nil { return .rule }
        return verdict.matchedBlocklistID == nil ? nil : .blocklist
    }

    static func whereAndWhen(_ connection: Connection, now: Date) -> String {
        let transport = connection.endpoint.transport.title
        let place = connection.servicePort == 0 ? transport : "Port \(connection.servicePort), " + transport
        let time = Formatting.relativeTime(from: connection.lastSeen, to: now, nowLabel: "just now")
        return place + ", " + (time == "just now" ? time : time + " ago")
    }

    private func showCause() {
        switch (connection.verdict.matchedRuleID, connection.verdict.matchedBlocklistID) {
        case (let rule?, _):
            model.showRule(rule)
        case (nil, let list?):
            model.selectedBlocklistID = list
            model.navigate(to: .blocklists)
        case (nil, nil):
            break
        }
        model.windowOpener?()
    }
}

private struct BlockedConnectionExplanation: View {
    @Environment(AppModel.self) private var model
    let connection: Connection

    var body: some View {
        if model.aiBusy(for: connection.id) {
            Label("Asking the model…", systemImage: "sparkles")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else if let answer = model.aiExplanation(for: connection.id) {
            Text(answer)
                .font(.caption)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            Button("Explain with AI") { model.askAIAbout(connection: connection, id: connection.id) }
                .buttonStyle(.link)
                .font(.caption)
        }
    }
}
