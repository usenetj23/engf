import SwiftUI
import ENGFCore

struct RuleConditionsSection: View {
    @Environment(AppModel.self) private var model
    let connection: Connection
    var showsEmpty = false

    var body: some View {
        let explained = model.ruleExplanations(for: connection)
        if !explained.isEmpty {
            Section(tr("Rule Conditions Now")) {
                ForEach(explained) { RuleConditionsRow(explanation: $0) }
            }
        } else if showsEmpty {
            Section(tr("Rule Conditions Now")) {
                Text(tr("No rule is about this connection. \(Verdict.shownReason(connection.verdict.reason))")).fixedSize(horizontal: false, vertical: true)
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
                Text(status).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Button(tr("Show Rule")) { model.showRule(rule.id) }.buttonStyle(.link).font(.caption)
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
                .accessibilityValue(check.passed ? tr("met") : tr("not met"))
            }
        }
        .padding(.vertical, Theme.Spacing.xxs)
    }

    private var status: String {
        if explanation.decided { return tr("Decided this connection") }
        if explanation.givesWay { return tr("The program’s signature could not be confirmed, so this rule asks only where nothing blocks") }
        if explanation.applies { return tr("All conditions met, did not decide") }
        return tr("\(explanation.failed.count) conditions not met")
    }
}

enum RuleCheckText {
    static func text(_ kind: RuleCheck.Kind, rule: Rule, model: AppModel) -> String {
        let c = rule.condition
        switch kind {
        case .turnedOn: return tr("Rule turned on")
        case .sectionOn: return tr("Section turned on")
        case .thisMac: return tr("Rule applies on this Mac")
        case .groupOn: return tr("Rule group “\(model.group(id: rule.groupID)?.title ?? tr("missing"))” turned on")
        case .inProfile: return tr("Rule group “\(model.group(id: rule.groupID)?.title ?? tr("missing"))” used by the profile in force")
        case .notExpired: return tr("Rule not expired")
        case .schedule: return tr("Within the rule’s schedule")
        case .sectionSchedule: return tr("Within the section’s schedule")
        case .appGroupSchedule: return tr("Within the application group’s schedule")
        case .application: return tr("Application: \(RuleText.appName(c.app, appGroups: model.appGroups))")
        case .verifiedDeveloper: return tr("From a verified developer")
        case .owner: return owner(c.owner)
        case .script: return c.script.map { tr("Running \($0.name)") } ?? tr("Running a script")
        case .startedBy: return startedBy(c.via.map(AppDisplayName.resolve), atAnyDepth: c.viaAnyDepth == true)
        case .whileInterface: return whileInterface(c.whileInterface)
        case .server: return tr("Server: \(shown(c.server.phrase))")
        case .country: return c.geo.phrase.map { tr("Country: \(shown($0))") } ?? tr("Country: any")
        case .port: return tr("Port: \(c.port.title)")
        case .transport: return tr("Protocol: \(c.transport.title)")
        case .direction: return tr("Direction: \(c.direction.title)")
        case .interface: return tr("Interface: \(c.interface.displayTitle)")
        case .vpn: return tr("Only through a VPN")
        case .exitCountry: return rule.exitCountry.map { tr("Exit country: \(shown($0.phrase))") } ?? tr("Exit country: chosen countries")
        }
    }

    private static func owner(_ owner: ProcessOwner?) -> String {
        switch owner {
        case .system: tr("Process run by the system")
        case .user(let id): id == getuid() ? tr("Process run by you") : tr("Process run by \(LocalUsers.name(for: id))")
        case nil: tr("Process owner")
        }
    }

    private static func startedBy(_ program: String?, atAnyDepth: Bool) -> String {
        switch (program, atAnyDepth) {
        case (let program?, false): tr("Started by \(program)")
        case (let program?, true): tr("Started by \(program), also through other programs")
        case (nil, false): tr("Started by an application")
        case (nil, true): tr("Started by an application, also through other programs")
        }
    }

    private static func whileInterface(_ activity: InterfaceActivity?) -> String {
        switch activity {
        case .active(let kind): tr("Only while \(InterfaceActivity.name(kind)) is active")
        case .inactive(let kind): tr("Only while \(InterfaceActivity.name(kind)) is not active")
        case nil: tr("Only while an interface is in use")
        }
    }
}
