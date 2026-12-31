import ENGFRust
import Foundation


private enum Cause: UInt8 {
    case filterOff, systemEssential, paused, callMode, dataLimit, outsideVPN, exitCountry, killSwitch, rule, lockdownRule
    case blocklist, localIncoming, lockdownIncoming, incomingDefault, lockdownLocal, lockdown, modeDefault, noRules
}

private enum Outcome: UInt8 { case asDecided, monitored, reportOnly }

extension RuleCore {
    func verdict(_ decision: EngfDecision, request: ConnectionRequest) -> Verdict? {
        guard let outcome = Outcome(rawValue: decision.outcome), let decided = decided(decision, reported: outcome == .reportOnly, request: request) else { return nil }
        switch outcome {
        case .asDecided: return decided
        case .monitored: return Self.monitored(decided)
        case .reportOnly: return Verdict(action: .allow, source: decided.source, reason: VerdictReason.reportOnly(decided), wouldHave: decided.action)
        }
    }

    private static func monitored(_ decided: Verdict) -> Verdict {
        Verdict(action: .allow, source: decided.source, reason: VerdictReason.monitoring(decided), wouldHave: decided.action)
    }

    private func decided(_ decision: EngfDecision, reported: Bool, request: ConnectionRequest) -> Verdict? {
        guard let cause = Cause(rawValue: decision.cause), let action = RuleAction(wireCode: decision.action) else { return nil }
        let cfg = configuration, place = Int(decision.place)
        func noting(_ reason: String) -> String { VerdictReason.noting(programChanged: decision.is_changed, reason) }
        func verdict(_ source: Verdict.Source, _ reason: String) -> Verdict { Verdict(action: action, source: source, reason: reason) }
        switch cause {
        case .filterOff: return verdict(.filterDisabled, VerdictReason.filterOff)
        case .systemEssential: return verdict(.systemEssential, VerdictReason.systemEssential)
        case .paused: return verdict(.paused, VerdictReason.paused(until: cfg.pause?.until))
        case .callMode:
            return cfg.callModeApps.indices.contains(place) ? verdict(.callMode, VerdictReason.callMode(cfg.callModeApps[place])) : nil
        case .dataLimit:
            guard cfg.dataLimited.indices.contains(place), let until = cfg.dataLimitUntil else { return nil }
            return verdict(.dataLimit, VerdictReason.dataLimit(cfg.dataLimited[place], until: until))
        case .killSwitch: return verdict(.vpnKillSwitch, VerdictReason.killSwitch)
        case .outsideVPN, .exitCountry, .rule, .lockdownRule:
            return rule(decision.place, doing: decision.rule_action).map { ruleVerdict(cause, rule: $0, action: action, request: request) }
        case .blocklist:
            guard let hit = hit(decision, reported: reported, host: request.host, aliases: request.aliases) else { return nil }
            return verdict(.blocklist(id: hit.list.id, entry: hit.entry), VerdictReason.blocklist(hit.list.name, entry: hit.entry, alias: hit.alias, host: request.host))
        case .localIncoming: return verdict(.localNetworkIncoming, VerdictReason.localIncoming)
        case .lockdownIncoming: return verdict(.lockdown, VerdictReason.lockdownIncoming)
        case .incomingDefault: return verdict(.incomingDefault, noting(VerdictReason.incomingDefault(action)))
        case .lockdownLocal: return verdict(.lockdown, VerdictReason.lockdownLocal)
        case .lockdown: return verdict(.lockdown, noting(VerdictReason.lockdown))
        case .modeDefault: return verdict(.modeDefault(cfg.mode), noting(VerdictReason.unmatched(cfg.mode)))
        case .noRules: return verdict(.lockdown, VerdictReason.noRules)
        }
    }

    private func ruleVerdict(_ cause: Cause, rule: Rule, action: RuleAction, request: ConnectionRequest) -> Verdict {
        let groups = configuration.appGroups
        let (source, reason): (Verdict.Source, String) = switch cause {
        case .outsideVPN: (.rule(rule.id), VerdictReason.onlyThroughVPN(rule, groups))
        case .exitCountry: (.rule(rule.id), VerdictReason.exitCountry(rule, groups, exit: configuration.exitCountry(through: request.interface)))
        case .lockdownRule: (.lockdown, VerdictReason.lockdown(rule, groups))
        default: (.rule(rule.id), VerdictReason.rule(rule, groups))
        }
        return Verdict(action: action, source: source, reason: reason)
    }

    static func strictVerdict(_ request: ConnectionRequest, _ configuration: RuleEngine.Configuration, now: Date) -> Verdict {
        let decision = strict(request, configuration, now: now)
        let decided = switch Cause(rawValue: decision.cause) {
        case .filterOff: Verdict(action: .allow, source: .filterDisabled, reason: VerdictReason.filterOff)
        case .systemEssential: Verdict(action: .allow, source: .systemEssential, reason: VerdictReason.systemEssential)
        case .paused: Verdict(action: .allow, source: .paused, reason: VerdictReason.paused(until: configuration.pause?.until))
        default: Verdict(action: RuleAction(wireCode: decision.action) == .allow ? .allow : .deny, source: .lockdown, reason: VerdictReason.noRules)
        }
        return Outcome(rawValue: decision.outcome) == .monitored ? monitored(decided) : decided
    }
}
