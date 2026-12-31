import Foundation
import ENGFCore

extension AppModel {
    private func noGroupForNewRule() { fail(tr("No rule group"), tr("Create a rule group first.")) }

    public func presentNewRuleEditor(for connection: Connection? = nil) {
        newRuleAnchor = nil
        guard let group = connection.flatMap({ ruleGroup(forNewRuleOf: $0.app) }) ?? defaultGroup else { noGroupForNewRule(); return }
        guard let connection else {
            openRuleEditor(RuleEditorRequest(rule: Rule(action: .allow, condition: RuleCondition(), groupID: group.id), isNew: true))
            return
        }
        let draft = connectionRule(.allow, for: connection, groupID: group.id)
            ?? Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
        openRuleEditor(RuleEditorRequest(rule: draft, isNew: true, context: tr("From the connection to \(connection.endpoint.displayHost)")))
    }

    public func presentNewRuleEditor(for alert: PendingAlert, decision: AlertDecision? = nil) {
        guard let group = ruleGroup(forNewRuleOf: alert.app) else { noGroupForNewRule(); return }
        let answer = decision ?? AlertDecision(action: .allow, serverScope: settings.defaultAlertScope, portScope: .one, remember: .forever)
        let host = alert.endpoint.displayHost
        let fallback = RuleCondition(app: .app(alert.app.ref()), server: .host(host), port: .single(alert.endpoint.servicePort(alert.direction)))
        let draft = answer.makeRule(for: alert, groupID: group.id) ?? Rule(action: answer.action, condition: fallback, groupID: group.id)
        openRuleEditor(RuleEditorRequest(rule: draft, isNew: true, context: tr("From the connection to \(host)"), alert: alert))
    }

    public func presentNewRuleEditor(forApp app: AppIdentity) {
        guard let group = ruleGroup(forNewRuleOf: app) else { noGroupForNewRule(); return }
        let draft = Rule(action: .allow, condition: RuleCondition(app: .app(app.ref()), direction: .outgoing), groupID: group.id)
        openRuleEditor(RuleEditorRequest(rule: draft, isNew: true, context: tr("For \(app.name)##application")))
    }

    func presentNewRuleEditor(blockingCountry code: String, name: String) {
        guard let group = defaultGroup else { noGroupForNewRule(); return }
        let draft = Rule(action: .deny, condition: RuleCondition(direction: .outgoing, geo: .countries([code])), groupID: group.id)
        openRuleEditor(RuleEditorRequest(rule: draft, isNew: true, context: tr("For connections to \(name)")))
    }

    public func presentRuleEditor(editing rule: Rule) {
        guard !BuiltInRules.isBuiltIn(ruleID: rule.id) else { fail(Self.builtInTitle, Self.builtInEditMessage); return }
        openRuleEditor(RuleEditorRequest(rule: rule, isNew: false))
    }

    func openRuleEditor(_ request: RuleEditorRequest) {
        ruleEditorRequest = request
        ruleEditorOpener?()
    }

    @discardableResult
    public func commitRuleEditor(_ request: RuleEditorRequest) -> Bool {
        guard validate(request.rule).isEmpty else { return false }
        if request.isNew {
            guard addRule(request.rule) != nil else { return false }
            if let anchor = newRuleAnchor { placeNewRule(request.rule.id, at: anchor) }
        } else {
            guard updateRule(request.rule) else { return false }
        }
        dismissRuleEditor()
        selectedRuleID = request.rule.id
        if let alert = request.alert { answerAlert(alert, savedRuleAction: request.rule.action) }
        return true
    }

    private func placeNewRule(_ id: UUID, at anchor: UUID) {
        if ruleSeparators.contains(where: { $0.id == anchor }) {
            assign([id], toSeparator: anchor, by: .app)
        } else if rule(id: anchor) != nil {
            moveInOrder([id], before: anchor, separator: section(anchor), by: .app)
        }
    }

    public func dismissRuleEditor() {
        ruleEditorRequest = nil
        newRuleAnchor = nil
    }
}
