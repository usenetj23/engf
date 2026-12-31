import Foundation
import ENGFCore

extension AppModel {
    func containmentPlan(agent: AppRef, providerDomains: [String], domains: [String], localNetwork: Bool) -> AgentContainment.Plan {
        let configuration = engineConfiguration.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce)
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        let identity = AppIdentity(name: agent.name, bundleID: agent.bundleID, path: agent.path ?? "",
                                   signing: CodeSigning(kind: agent.teamID == nil ? .unsigned : .developerID, teamID: agent.teamID))
        let now = clock()
        return AgentContainment.plan(agent: agent, providerDomains: providerDomains, domains: domains, localNetwork: localNetwork,
                                     groupID: UUID(), createdAt: now) { server in
            let name: String
            switch server {
            case .host(let h), .domain(let h): name = h
            default: return false
            }
            let request = ConnectionRequest(app: identity, host: name, ip: nil, port: 443)
            return RuleSimulation.run(request, engine: engine, now: now).verdict.action == .deny
        }
    }

    @discardableResult
    func containAgent(_ agent: AppRef, providerDomains: [String], domains: [String], localNetwork: Bool) -> RuleGroup? {
        guard !isSettingsLocked else { fail(tr("Can’t contain the agent"), tr("eNGF settings are locked. Unlock them first.")); return nil }
        guard containmentGroup(for: agent) == nil else { fail(tr("Can’t contain the agent"), tr("\(agent.name) is already contained. Edit or remove that rule group first.")); return nil }
        let plan = containmentPlan(agent: agent, providerDomains: providerDomains, domains: domains, localNetwork: localNetwork)
        if let issue = plan.rules.lazy.compactMap({ self.validate($0).first }).first { fail(tr("Can’t contain the agent"), issue); return nil }
        return changeRulesTogether {
            let group = addGroup(name: AgentContainment.groupName(for: agent), color: .purple)
            for var rule in plan.rules {
                rule.groupID = group.id
                addRule(rule)
            }
            return group
        }
    }

    func containmentGroup(for agent: AppRef) -> RuleGroup? {
        groups.first { $0.name == AgentContainment.groupName(for: agent) }
    }

    func agentRef(named process: String) -> (agent: AppRef, known: KnownAgent)? {
        guard let app = connections.first(where: { $0.app.name == process && KnownAgent.match(name: $0.app.name, path: $0.app.path) != nil })?.app,
              let known = KnownAgent.match(name: app.name, path: app.path) else { return nil }
        return (app.ref(), known)
    }
}
