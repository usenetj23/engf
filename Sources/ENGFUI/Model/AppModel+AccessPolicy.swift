import Foundation
import ENGFCore

public struct PolicyNote: Sendable, Equatable {
    public var developer: String?
    public var purpose: String
    public var isEssential: Bool
    public var denyConsequences: String?
}

extension AppModel {
    private static let policyCacheLimit = 64

    func checkAccessPolicy(for alert: PendingAlert) async { await checkAccessPolicy(for: alert.app) }

    func checkAccessPolicy(for app: AppIdentity) async {
        guard let bundle = Self.bundleURL(of: app), app.signing.isVerified else { return }
        if accessPolicies[bundle.path] == nil, accessPolicies.count >= Self.policyCacheLimit { accessPolicies.removeAll() }
        let set = await Self.accessPolicies(in: bundle)
        if let known = accessPolicies[bundle.path], known == set { return }
        accessPolicies[bundle.path] = .some(set)
        accessPolicyRevision &+= 1
    }

    func policySet(for app: AppIdentity) -> InternetAccessPolicySet? {
        _ = accessPolicyRevision
        guard let bundle = Self.bundleURL(of: app), let set = accessPolicies[bundle.path] ?? nil, !set.isEmpty else { return nil }
        return set
    }

    func policyNote(for alert: PendingAlert) -> PolicyNote? {
        guard let bundle = Self.bundleURL(of: alert.app), let set = policySet(for: alert.app),
              let entry = set.entry(forExecutable: alert.app.path, in: bundle, host: alert.endpoint.host, ip: alert.endpoint.ip,
                                    port: alert.endpoint.servicePort(alert.direction), transport: alert.endpoint.transport,
                                    incoming: alert.direction == .incoming) else { return nil }
        let policy = set.component(forExecutable: alert.app.path, in: bundle)?.policy ?? set.app
        return PolicyNote(developer: policy?.developerName ?? set.app?.developerName, purpose: entry.purpose,
                          isEssential: entry.relevance == .essential, denyConsequences: entry.denyConsequences)
    }

    func policyVerdict(for app: AppIdentity, entry: InternetAccessPolicy.Connection) -> RuleAction? {
        guard let target = entry.hosts.first(where: Self.isConcreteTarget) else { return nil }
        let (host, ip) = RuleSimulation.server(from: target)
        let port = entry.ports.first?.lowerBound ?? 443
        let request = ConnectionRequest(app: app, host: host, ip: ip, port: port, transport: entry.transport ?? .tcp,
                                        direction: entry.isIncoming ? .incoming : .outgoing, localPort: entry.isIncoming ? port : nil)
        let configuration = engineConfiguration.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce)
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        return RuleSimulation.run(request, engine: engine, now: clock()).verdict.action
    }

    private static func isConcreteTarget(_ host: String) -> Bool {
        !(host.contains("*") || host.hasPrefix("=") || host == "local-net" || host == "bpf" || host.contains("/"))
    }

    @concurrent private static func accessPolicies(in bundle: URL) async -> InternetAccessPolicySet {
        InternetAccessPolicyCache.shared.policies(bundle: bundle)
    }
}
