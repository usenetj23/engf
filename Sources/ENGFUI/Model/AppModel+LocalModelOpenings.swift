import Foundation
import ENGFCore

extension AppModel {
    typealias Opening = (app: AppIdentity, name: String, request: ConnectionRequest)

    private static let maximumEntries = 1_000

    func examples(of rules: [Rule], for apps: [AppIdentity], in engine: RuleEngine) -> [Opening] {
        let now = clock()
        return rules.flatMap { rule in
            apps.flatMap { app in
                examples(of: rule, for: app).filter { example in engine.applicableRules(for: example.request, now: now).contains { $0.id == rule.id } }
            }
        }
    }

    private func examples(of rule: Rule, for app: AppIdentity) -> [Opening] {
        var servers = [rule.condition.server]
        if case .group(let id) = rule.condition.server {
            servers = (hostGroups.first { $0.id == id }?.entries ?? []).prefix(Self.maximumEntries).flatMap(HostGroup.matchers(for:))
        }
        let ports = examplePorts(of: rule.condition)
        return servers.flatMap { server in
            Self.addresses(of: server).flatMap { name, host, ip in
                ports.map { port, transport, isOnly in
                    let isNear = server == .network(.onLink) || ip == Self.anyNearby
                    let isWeb = port == 443 || transport == .icmp
                    let place = isWeb ? name : tr("\(name), port \(String(port))")
                    return (app, transport == .tcp || !isOnly ? place : "\(place) (\(transport.rawValue.uppercased()))",
                            ConnectionRequest(app: app, host: host, ip: ip, port: port, transport: transport, onLocalSubnet: isNear, onLinkSubnet: isNear))
                }
            }
        }
    }

    private static func addresses(of server: ServerMatcher) -> [(name: String, host: String?, ip: String)] {
        let nearby = (name: tr("other devices in the local network"), host: String?.none, ip: anyNearby)
        switch server {
        case .any: return [(tr("other servers on the internet"), nil, anywhere), nearby]
        case .host(let name), .domain(let name): return IPAddress(name) == nil ? [(name, name, anywhere)] : [(name, nil, name)]
        case .cidr(let range): return [(range.network.description, nil, range.network.description)]
        case .network(.localNetwork), .network(.onLink): return [nearby]
        case .network(.multicast), .network(.bonjour): return [("224.0.0.251", nil, "224.0.0.251")]
        case .network(.broadcast): return [("255.255.255.255", nil, "255.255.255.255")]
        case .regex, .group, .unsupported: return []
        }
    }

    private func examplePorts(of condition: RuleCondition) -> [(port: UInt16, transport: TransportProtocol, isOnly: Bool)] {
        let ports: [(UInt16, TransportMatcher)] = switch condition.port {
        case .any: [(443, .any)]
        case .single(let port): [(port, .any)]
        case .range(let low, let high): [(low, .any), (high, .any)]
        case .group(let id): (portGroups.first { $0.id == id }?.entries ?? []).flatMap(PortGroup.items(for:)).flatMap { [($0.low, $0.transport), ($0.high, $0.transport)] }
        }
        return ports.flatMap { port, own in
            let all: [TransportProtocol] = [.tcp, .udp, .icmp]
            return all.filter { condition.transport.matches($0) && own.matches($0) && ($0 != .icmp || condition.transport == .icmp) }.map { (port, $0, condition.transport != .any || own != .any) }
        }
    }
}
