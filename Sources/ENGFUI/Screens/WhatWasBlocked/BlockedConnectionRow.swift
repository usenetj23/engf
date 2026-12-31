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
            if let refuser, let cause = Self.cause(of: refuser) {
                pill(tr("Show Why")) { showCause(refuser) }
                    .help(cause == .rule ? tr("Open the rule that denied it") : tr("Open the blocklist that denied it"))
            }
            if connection.isDenied {
                pill(tr("Allow"), action: allow)
                    .accessibilityLabel(tr("Allow \(connection.app.name) to connect to \(connection.endpoint.displayHost)"))
            } else {
                Text(tr("Allowed now")).font(.caption).foregroundStyle(Theme.allowed)
            }
        }
        .padding(.vertical, Theme.Spacing.xxs)
        .accessibilityElement(children: .contain)
    }

    private var refuser: Verdict? {
        guard let verdict = connection.lastRefusal?.verdict else { return nil }
        if let id = verdict.matchedRuleID, model.rule(id: id) == nil { return nil }
        if let id = verdict.matchedBlocklistID, !model.blocklists.contains(where: { $0.id == id }) { return nil }
        return verdict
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
            if let verdict = connection.lastRefusal?.verdict {
                Text(shown(verdict.reason))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if model.aiConfigured {
                BlockedConnectionExplanation(connection: connection)
            }
        }
    }

    private var conditionsButton: some View {
        pill(tr("Conditions")) { isShowingConditions = true }
            .help(tr("Which conditions of the rules for this connection are met"))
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
        let place = connection.servicePort == 0 ? transport : tr("Port \(String(connection.servicePort)), \(transport)")
        let time = Formatting.relativeTime(from: connection.lastRefusal?.at ?? connection.lastSeen, to: now, nowLabel: "")
        return place + ", " + (time.isEmpty ? tr("just now") : tr("\(time) ago"))
    }

    private func showCause(_ verdict: Verdict) {
        switch (verdict.matchedRuleID, verdict.matchedBlocklistID) {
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
            Label(tr("Asking the model…"), systemImage: "sparkles")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else if let answer = model.aiExplanation(for: connection.id) {
            Text(answer)
                .font(.caption)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        } else {
            Button(tr("Explain with AI")) { model.askAIAbout(connection: connection, id: connection.id) }
                .buttonStyle(.link)
                .font(.caption)
        }
    }
}
