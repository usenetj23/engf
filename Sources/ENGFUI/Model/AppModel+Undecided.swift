import Foundation
import ENGFCore

extension AppModel {
    public func undecidedIDs(among list: some Sequence<Connection>) -> Set<String> {
        guard let evaluator else { return [] }
        let configuration = rulesAsWritten
        let now = clock()
        let fingerprint = configuration.fingerprint
        if undecidedCache.fingerprint != fingerprint || now.timeIntervalSince(undecidedCache.computedAt) > 30 {
            undecidedCache = UndecidedCache(fingerprint: fingerprint, computedAt: now)
        }
        var ids = Set<String>()
        var engine: RuleEngine?
        for c in list where c.verdict.source != .oneTimeDecision {
            if let known = undecidedCache.byID[c.id] {
                if known { ids.insert(c.id) }
                continue
            }
            let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
            if engine == nil { engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) }
            let verdict = engine?.evaluate(request, now: now) ?? evaluator.evaluate(request, configuration: configuration, now: now)
            let isUndecided = switch verdict.source {
            case .modeDefault, .incomingDefault: true
            default: false
            }
            undecidedCache.byID[c.id] = isUndecided
            if isUndecided { ids.insert(c.id) }
        }
        return ids
    }

    private var rulesAsWritten: RuleEngine.Configuration {
        var configuration = engineConfiguration
        configuration.filterEnabled = true
        configuration.monitorOnly = false
        configuration.pause = nil
        configuration.lockdown = false
        return configuration
    }

    public func ruleExplanations(for c: Connection) -> [RuleExplanation] {
        let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
        let configuration = rulesAsWritten.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce)
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        return engine.explain(request, now: clock()).map(namingWhyItIsOff)
    }

    private func namingWhyItIsOff(_ explanation: RuleExplanation) -> RuleExplanation {
        guard let written = rule(id: explanation.rule.id), written.isEnabled,
              let index = explanation.checks.firstIndex(where: { $0.kind == .turnedOn && !$0.passed }) else { return explanation }
        var named = explanation
        let bySection = ruleSeparators.holder(for: written).map { !$0.isActive } ?? false
        let byMac = !isHere(written.machineID) || group(id: written.groupID).map { !isHere($0.machineID) } == true
        named.checks[index].kind = bySection ? .sectionOn : .thisMac
        if bySection, byMac { named.checks.insert(RuleCheck(.thisMac, false), at: index + 1) }
        return named
    }

    public func decidingRule(for c: Connection) -> Rule? {
        let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
        return evaluator?.evaluate(request, configuration: rulesAsWritten.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce), now: clock())
            .matchedRuleID.flatMap { rule(id: $0) }
    }

    public func chosenAction(for c: Connection) -> RuleAction {
        switch decidingRule(for: c)?.action ?? c.verdict.action {
        case .deny: .deny
        case .ask: .ask
        default: .allow
        }
    }

    public func showRule(_ id: UUID) {
        rulesScope = .all
        navigate(to: .rules)
        selectedRuleID = id
    }

    @discardableResult
    public func decideUndecided(_ action: RuleAction, for c: Connection) -> Rule? {
        guard undecidedIDs(among: [c]).contains(c.id) else { return nil }
        guard let g = ruleGroup(forNewRuleOf: c.app) else { fail("No rule group", "Create a rule group first."); return nil }
        guard let rule = connectionRule(action, for: c, groupID: g.id), let added = addRule(rule) else { return nil }
        ensureDecides(added, for: ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface))
        reevaluateVerdictNow(ofFlow: c.id)
        return added
    }

    func connectionRule(_ action: RuleAction, for c: Connection, groupID: UUID) -> Rule? {
        let alert = PendingAlert(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface, pid: c.pid)
        let decision = AlertDecision(action: action, serverScope: settings.defaultAlertScope, portScope: .one, remember: .forever)
        return decision.makeRule(for: alert, groupID: groupID, now: clock())
    }
}
