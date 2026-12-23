import SwiftUI
import ENGFCore

struct RuleConditionsSection: View {
    @Environment(AppModel.self) private var model
    let connection: Connection
    var showsEmpty = false

    var body: some View {
        let explained = model.ruleExplanations(for: connection)
        if !explained.isEmpty {
            Section("Rule Conditions Now") {
                ForEach(explained) { RuleConditionsRow(explanation: $0) }
            }
        } else if showsEmpty {
            Section("Rule Conditions Now") {
                Text("No rule is about this connection. \(connection.verdict.reason)").fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct RuleConditionsRow: View {
    @Environment(AppModel.self) private var model
    let explanation: RuleExplanation

    var body: some View {
        let rule = explanation.rule
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(spacing: Theme.Spacing.s) {
                TagLabel(rule.action.title, tone: rule.action == .allow ? .success : rule.action == .deny ? .danger : .warning)
                Text(status).font(.caption).foregroundStyle(.secondary)
                Spacer(minLength: 0)
                Button("Show Rule") { model.showRule(rule.id) }.buttonStyle(.link).font(.caption)
            }
            Text(model.ruleSentence(rule)).font(.callout).fixedSize(horizontal: false, vertical: true)
            ForEach(explanation.checks, id: \.kind) { check in
                Label {
                    Text(RuleCheckText.text(check.kind, rule: rule, model: model)).font(.caption)
                } icon: {
                    Image(systemName: check.passed ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .foregroundStyle(check.passed ? Theme.allowed : Theme.problem)
                }
                .accessibilityElement(children: .combine)
                .accessibilityValue(check.passed ? "met" : "not met")
            }
        }
        .padding(.vertical, Theme.Spacing.xxs)
    }

    private var status: String {
        if explanation.decided { return "Decided this connection" }
        if explanation.applies { return "All conditions met, did not decide" }
        let n = explanation.failed.count
        return n == 1 ? "1 condition not met" : "\(n) conditions not met"
    }
}

enum RuleCheckText {
    static func text(_ kind: RuleCheck.Kind, rule: Rule, model: AppModel) -> String {
        let c = rule.condition
        switch kind {
        case .turnedOn: return "Rule turned on"
        case .sectionOn: return "Section turned on"
        case .thisMac: return "Rule applies on this Mac"
        case .groupOn: return "Rule group “\(model.group(id: rule.groupID)?.name ?? "missing")” turned on"
        case .inProfile: return "Rule group “\(model.group(id: rule.groupID)?.name ?? "missing")” used by the profile in force"
        case .notExpired: return "Rule not expired"
        case .schedule: return "Within the rule’s schedule"
        case .sectionSchedule: return "Within the section’s schedule"
        case .appGroupSchedule: return "Within the application group’s schedule"
        case .application: return "Application: \(RuleText.appName(c.app, appGroups: model.appGroups))"
        case .verifiedDeveloper: return "From a verified developer"
        case .owner: return "Process " + (c.owner?.phrase ?? "owner")
        case .script: return "Running \(c.script?.name ?? "a script")"
        case .startedBy: return "Started by \(c.via.map(AppDisplayName.resolve) ?? "an application")" + (c.viaAnyDepth == true ? ", also through other programs" : "")
        case .whileInterface: return "Only \(c.whileInterface?.phrase ?? "while an interface is in use")"
        case .server: return "Server: \(c.server.phrase)"
        case .country: return "Country: \(c.geo.phrase ?? "any")"
        case .port: return "Port: \(c.port.title)"
        case .transport: return "Protocol: \(c.transport.title)"
        case .direction: return "Direction: \(c.direction.title)"
        case .interface: return "Interface: \(c.interface.displayTitle)"
        case .vpn: return "Only through a VPN"
        case .exitCountry: return "Exit country: \(rule.exitCountry?.phrase ?? "chosen countries")"
        }
    }
}
