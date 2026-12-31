import SwiftUI
import ENGFCore

public enum TemporarySpan: CaseIterable, Sendable {
    case fiveMinutes, untilLogout

    var title: String {
        switch self {
        case .fiveMinutes: tr("For 5 Minutes")
        case .untilLogout: tr("Until Logout")
        }
    }

    func lifetime(from now: Date) -> RuleLifetime {
        switch self {
        case .fiveMinutes: .until(now.addingTimeInterval(300))
        case .untilLogout: .untilLogout
        }
    }
}

extension AppModel {
    static let temporaryNote = RuleMark.temporary.note

    public var temporaryDecisions: [Rule] {
        let now = clock()
        return rules.filter { $0.mark == .temporary && $0.lifetime != .forever && !$0.lifetime.isExpired(at: now) }
    }

    func connection(for entry: LogEntry) -> Connection? {
        connections.first {
            $0.app.id == entry.appID && $0.endpoint.ip == entry.ip && $0.endpoint.port == entry.port && $0.direction == entry.direction
        }
    }

    func connectionForNewRule(_ entry: LogEntry) -> Connection? {
        if let recorded = connection(for: entry) { return recorded }
        guard let app = connections.first(where: { $0.app.id == entry.appID })?.app else { return nil }
        let endpoint = Endpoint(host: entry.host == entry.ip ? nil : entry.host, ip: entry.ip, port: entry.port,
                                transport: entry.transport, localPort: entry.localPort == 0 ? nil : entry.localPort)
        return Connection(app: app, endpoint: endpoint, direction: entry.direction,
                          verdict: Verdict(action: entry.action, source: .modeDefault(mode), reason: entry.reason))
    }

    @discardableResult
    public func decideTemporarily(_ action: RuleAction, for c: Connection, _ span: TemporarySpan) -> Rule? {
        guard permitsChange(by: .user, raisesProtection: action == .deny), let server = serverForRule(c) else { return nil }
        let condition = RuleCondition(app: .app(c.app.ref()), server: server, port: .any, transport: .any,
                                      direction: c.direction == .incoming ? .incoming : .outgoing)
        let made = changeRulesTogether { () -> Rule? in
            guard var rule = addTemporary(action, condition, app: c.app, span) else { return nil }
            if isTopToBottom {
                placeOnTop(rule)
            } else if evaluateIgnoringPause(ConnectionRequest(c))?.action != action {
                rule.isPriority = true
                updateRule(rule, by: .app)
            }
            return rule
        }
        if made != nil { reevaluateVerdictNow(ofFlow: c.id) }
        return made
    }

    @discardableResult
    public func decideTemporarily(_ action: RuleAction, forApp app: AppIdentity, _ span: TemporarySpan) -> Rule? {
        guard permitsChange(by: .user, raisesProtection: action == .deny) else { return nil }
        let condition = RuleCondition(app: .app(app.ref()), server: .any, port: .any, transport: .any, direction: .both)
        return changeRulesTogether {
            guard var rule = addTemporary(action, condition, app: app, span) else { return nil }
            if isTopToBottom {
                placeOnTop(rule)
            } else {
                rule.isPriority = true
                updateRule(rule, by: .app)
            }
            return rule
        }
    }

    private func addTemporary(_ action: RuleAction, _ condition: RuleCondition, app: AppIdentity, _ span: TemporarySpan) -> Rule? {
        for old in temporaryDecisions where old.condition == condition && !(isSettingsLocked && old.action == .deny) {
            deleteRule(old.id, by: .app)
        }
        guard let group = ruleGroup(forNewRuleOf: app) else { fail(tr("No rule group"), tr("Create a rule group first.")); return nil }
        let now = clock()
        return addRule(Rule(notes: Self.temporaryNote, action: action, condition: condition, createdAt: now,
                            lifetime: span.lifetime(from: now), groupID: group.id))
    }
}

struct TemporaryConnectionMenu: View {
    let model: AppModel
    let connection: Connection

    var body: some View {
        ForEach([RuleAction.allow, .deny], id: \.self) { action in
            Menu(action == .allow ? tr("Allow Temporarily") : tr("Deny Temporarily"), systemImage: "timer") {
                ForEach(TemporarySpan.allCases, id: \.self) { span in
                    Button(span.title) { model.decideTemporarily(action, for: connection, span) }
                }
            }
        }
    }
}

struct TemporaryAppAllowItem: View {
    let model: AppModel
    let app: AppIdentity

    var body: some View {
        Button(tr("Allow \(app.name) For 5 Minutes")) { model.decideTemporarily(.allow, forApp: app, .fiveMinutes) }
            .disabled(model.isSettingsLocked)
    }
}

struct TemporaryAppDenyItems: View {
    let model: AppModel
    let app: AppIdentity

    var body: some View {
        ForEach(TemporarySpan.allCases, id: \.self) { span in
            Button(tr("Deny \(app.name) \(span.title)")) { model.decideTemporarily(.deny, forApp: app, span) }
        }
    }
}
