import Foundation
import ENGFCore

extension AppModel {
    func recordedAliases(of host: String?) -> [String: [String]] {
        guard let host = host.map(DomainName.normalize) else { return [:] }
        let known = connections.lazy.filter { $0.verdict.matchedBlocklistID != nil && $0.endpoint.host.map(DomainName.normalize) == host }
            .compactMap { ConnectionRequest($0).aliases[host]?.first }
        let names = Set(known).sorted()
        return names.isEmpty ? [:] : [host: names]
    }

    func siteVerdicts(host: String) -> [SiteVerdictLine] {
        let (name, address) = RuleSimulation.server(from: host)
        let configuration = engineConfiguration.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce)
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        let apps = Dictionary(connections.map { ($0.app.id, $0.app) }, uniquingKeysWith: { first, _ in first }).values
        let aliases = recordedAliases(of: name)
        return apps.sorted { $0.name < $1.name }.map { app in
            var request = ConnectionRequest(app: app, host: name, ip: address, port: 443)
            request.aliases = aliases
            let verdict = RuleSimulation.run(request, engine: engine, now: clock()).verdict
            return SiteVerdictLine(app: app.name, action: verdict.action, source: verdict.source, reason: verdict.reason)
        }
    }

    func ownConnectionVerdict() -> SiteOwnVerdict {
        guard status == .active, filterEnabled, !monitorOnly, pause == nil else { return { _, _, _ in nil } }
        let app = AppCatalog.resolver.identity(pid: getpid(), fallbackName: "eNGF")
        let configuration = engineConfiguration.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce)
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        let now = clock()
        return { host, address, port in
            let verdict = RuleSimulation.run(ConnectionRequest(app: app, host: host, ip: address, port: port), engine: engine, now: now).verdict
            return SiteVerdictLine(app: app.name, action: verdict.action, source: verdict.source, reason: verdict.reason)
        }
    }

    func siteDNSPolicy(host: String) -> SiteDNSPolicy {
        guard settings.dnsProtectionEnabled, SiteCheck.literalAddress(host) == nil,
              let query = try? DNSPacket(id: 1, flags: 0x0100, questions: [DNSQuestion(name: host, type: .a)]) else { return .off }
        switch dnsProxySettings.policy.evaluate(query, activeProfile: "default") {
        case .forward: return .forwarded
        case .blocked(let matched, _): return .blocked(matched: matched)
        case .overridden(let addresses): return .overridden(addresses.map(\.description))
        }
    }

    var siteEncryptedUpstream: DNSUpstream? {
        guard let upstream = DNSUpstreamSet.parse(settings.dnsUpstreamURL).set?.upstreams.first else { return nil }
        if case .plain = upstream.kind { return nil }
        return upstream
    }

    func runSiteCheck(host: String, onStep: @escaping @Sendable (SiteCheckStep) -> Void) async -> SiteCheckReport {
        let lines = siteVerdicts(host: host)
        let policy = siteDNSPolicy(host: host)
        let upstream = siteEncryptedUpstream
        let sinkhole = settings.dnsSinkholeAddress.trimmingCharacters(in: .whitespaces)
        return await SiteCheck.run(host: host, rules: lines, policy: policy, upstream: upstream, sinkhole: sinkhole.isEmpty ? nil : sinkhole,
                                   probes: NetworkSiteProbes(alertTimeout: TimeInterval(settings.alertTimeout) + Self.alertMargin),
                                   onStep: onStep, ownVerdict: ownConnectionVerdict())
    }

    private static let alertMargin: TimeInterval = 5
}
