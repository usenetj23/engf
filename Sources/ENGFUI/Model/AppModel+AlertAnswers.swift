import Foundation
import ENGFCore

extension AppModel {
    private func takeOffQueue(_ alert: PendingAlert) -> [PendingAlert] { alertQueue?.resolve(alert) ?? [alert] }

    private func repinnedRulesDecide(_ alert: PendingAlert, _ decision: AlertDecision) -> Bool {
        guard decision.action == .allow, !repinChangedProgramRules(for: alert.app).isEmpty,
              let verdict = evaluate(alert.request) else { return false }
        return verdict.isExplicit && verdict.action == decision.action
    }

    private func ruleAnswering(_ alert: PendingAlert, _ decision: AlertDecision, now: Date) -> Rule? {
        guard let group = group(forAnswer: decision, to: alert.app),
              var made = decision.makeRule(for: alert, groupID: group.id, now: now) else { return nil }
        if settings.markAutoRulesUnapproved { made.isUnapproved = true }
        return made
    }

    private func finishAnswer(_ answered: [PendingAlert], _ decision: AlertDecision) async {
        if decision.remember == .untilQuit {
            for alert in answered { if let pid = alert.pid { watchProcess(pid, of: alert.app) } }
        }
        dropAnsweredSuggestions()
        guard let filter = backend else { return }
        for alert in held(answered) { await filter.resolve(alert: alert, decision: decision) }
    }

    @discardableResult
    public func resolveAlert(_ alert: PendingAlert, decision: AlertDecision) async -> Rule? {
        if answeredTestAlert(alert, decision: decision) { return nil }
        let answered = takeOffQueue(alert)
        var created: Rule?
        if !repinnedRulesDecide(alert, decision), let rule = ruleAnswering(alert, decision, now: Date()) {
            let request = requestNamingStarter(alert, decision)
            created = foldAnswer(rule, for: request)
            if created == nil {
                created = addRule(rule)
                ensureDecides(created, for: request)
            }
        }
        await finishAnswer(answered, decision)
        return created
    }

    private func requestNamingStarter(_ alert: PendingAlert, _ decision: AlertDecision) -> ConnectionRequest {
        var request = alert.request
        guard let starter = decision.starter, let path = starter.path else { return request }
        let found = AppIdentityResolver().identity(executablePath: path)
        request.app.responsible = ResponsibleApp(name: starter.name, bundleID: starter.bundleID, path: path, signing: found.signing,
                                                 containerBundleID: found.containerBundleID)
        return request
    }

    public func resolveAllAlerts(decision: AlertDecision) async {
        let waiting = pendingAlerts
        guard !waiting.isEmpty else { return }
        let now = Date()
        var answered: [PendingAlert] = []
        var made: [(rule: Rule, alert: PendingAlert)] = []
        changeRulesTogether {
            for alert in waiting where !answeredTestAlert(alert, decision: decision) {
                answered += takeOffQueue(alert)
                guard !repinnedRulesDecide(alert, decision), let rule = ruleAnswering(alert, decision, now: now) else { continue }
                let twin: (Rule) -> Bool = { $0.action == rule.action && $0.lifetime == rule.lifetime && $0.condition == rule.condition }
                guard !made.contains(where: { twin($0.rule) }), !rules.contains(where: twin), validate(rule).isEmpty,
                      foldAnswer(rule, for: alert.request) == nil else { continue }
                made.append((rule, alert))
            }
            appendAnswerRules(made)
        }
        await finishAnswer(answered, decision)
    }

    private func appendAnswerRules(_ made: [(rule: Rule, alert: PendingAlert)]) {
        guard !made.isEmpty else { return }
        var ends: [UUID: Int] = [:]
        let placed = made.map { entry in
            var rule = entry.rule
            rule.sortOrder = ends[rule.groupID] ?? endOfGroup(rule.groupID)
            ends[rule.groupID] = rule.sortOrder + 1
            return rule
        }
        rules.append(contentsOf: placed)
        saveRules(placed)
        for (rule, entry) in zip(placed, made) { ensureDecides(rule, for: entry.alert.request) }
    }

    public func quickResolve(_ alert: PendingAlert, _ action: RuleAction) async {
        let remember = settings.defaultAlertRemember == .once ? .forever : settings.defaultAlertRemember
        await resolveAlert(alert, decision: AlertDecision(action: action, serverScope: settings.defaultAlertScope,
                                                          portScope: .one, remember: remember))
    }

    func answerAlert(_ alert: PendingAlert, savedRuleAction action: RuleAction) {
        guard action != .ask, pendingAlerts.contains(where: { $0.id == alert.id }) else { return }
        let answered = alertQueue?.resolve(alert) ?? []
        guard let filter = backend else { return }
        let waiting = held(answered)
        let decision = AlertDecision(action: action)
        Task { for held in waiting { await filter.resolve(alert: held, decision: decision) } }
    }

    public func showPendingAlerts() {
        guard !pendingAlerts.isEmpty else { return }
        alertPanelRequest += 1
    }

    public func showAlert(_ id: UUID) {
        alertQueue?.show(id)
        showPendingAlerts()
    }

    public func showNextAlert() { alertQueue?.showNext() }
    public func showPreviousAlert() { alertQueue?.showPrevious() }
}
