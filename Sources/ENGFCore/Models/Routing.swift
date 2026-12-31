import ENGFRust
import Foundation

public enum RouteTarget: Sendable, Hashable, Codable {
    case interface(name: String)
    case socks5(host: String, port: UInt16)
    case httpConnect(host: String, port: UInt16)
    case profileNetwork(profileID: UUID)
    case vpn(serviceID: String?)
    case endpoint(host: String, port: UInt16?)
    case unsupported(kind: String)

    public static let vpnFlagKey = "ENGFRouteViaVPN"

    private enum CodingKeys: String, CodingKey { case kind, name, host, port, profile, service }

    public init(from decoder: Decoder) throws {
        guard let c = try? decoder.container(keyedBy: CodingKeys.self) else { self = .unsupported(kind: ""); return }
        let kind = (try? c.decode(String.self, forKey: .kind)) ?? ""
        switch kind {
        case "interface":
            if let name = try? c.decode(String.self, forKey: .name) { self = .interface(name: name) } else { self = .unsupported(kind: kind) }
        case "socks5", "httpConnect":
            guard let host = try? c.decode(String.self, forKey: .host), let port = try? c.decode(UInt16.self, forKey: .port) else {
                self = .unsupported(kind: kind); return
            }
            self = kind == "socks5" ? .socks5(host: host, port: port) : .httpConnect(host: host, port: port)
        case "profileNetwork":
            if let id = try? c.decode(UUID.self, forKey: .profile) { self = .profileNetwork(profileID: id) } else { self = .unsupported(kind: kind) }
        case "vpn":
            if let id = try? c.decode(String.self, forKey: .service) { self = .vpn(serviceID: id) } else { self = .unsupported(kind: kind) }
        case "anyVPN":
            self = .vpn(serviceID: nil)
        case "endpoint":
            let hasPort = c.contains(.port) && (try? c.decodeNil(forKey: .port)) != true
            let port = try? c.decode(UInt16.self, forKey: .port)
            guard let host = try? c.decode(String.self, forKey: .host), !hasPort || port != nil else { self = .unsupported(kind: kind); return }
            self = .endpoint(host: host, port: port)
        default:
            self = .unsupported(kind: kind)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .interface(let name): try c.encode("interface", forKey: .kind); try c.encode(name, forKey: .name)
        case .socks5(let host, let port): try c.encode("socks5", forKey: .kind); try c.encode(host, forKey: .host); try c.encode(port, forKey: .port)
        case .httpConnect(let host, let port):
            try c.encode("httpConnect", forKey: .kind); try c.encode(host, forKey: .host); try c.encode(port, forKey: .port)
        case .profileNetwork(let id): try c.encode("profileNetwork", forKey: .kind); try c.encode(id, forKey: .profile)
        case .vpn(let id?): try c.encode("vpn", forKey: .kind); try c.encode(id, forKey: .service)
        case .vpn(nil): try c.encode("anyVPN", forKey: .kind)
        case .endpoint(let host, let port):
            try c.encode("endpoint", forKey: .kind); try c.encode(host, forKey: .host); try c.encodeIfPresent(port, forKey: .port)
        case .unsupported(let kind): try c.encode(kind, forKey: .kind)
        }
    }

    public var phrase: String { shown(storedPhrase) }

    public var storedPhrase: String {
        switch self {
        case .interface(let name): name
        case .socks5(let host, let port): stored("SOCKS5 proxy \(Self.hostPort(host, port))")
        case .httpConnect(let host, let port): stored("HTTP proxy \(Self.hostPort(host, port))")
        case .profileNetwork: stored("a known network")
        case .vpn(nil): stored("any VPN")
        case .vpn: stored("a VPN")
        case .endpoint(let host, let port?): stored("server \(Self.hostPort(host, port))")
        case .endpoint(let host, nil): stored("server \(host)")
        case .unsupported: stored("a route this version does not know")
        }
    }

    private static func hostPort(_ host: String, _ port: UInt16) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    public var isNamedByTheApp: Bool {
        switch self {
        case .profileNetwork, .vpn(.some): true
        default: false
        }
    }

    public func carries(_ transport: TransportProtocol) -> Bool {
        RuleWire.written { $0.target(self) }.read { engf_route_carries($0, $1, transport.wireCode) }
    }

    public var problem: String? {
        let code = RuleWire.written { $0.target(self) }.read(engf_route_problem)
        let name = switch self {
        case .interface(let name): name
        case .socks5(let host, _), .httpConnect(let host, _), .endpoint(let host, _): host
        case .vpn(let id): id ?? ""
        case .profileNetwork: ""
        case .unsupported(let kind): kind
        }
        return switch code {
        case 0: nil
        case 1: tr("“\(name)” is not an interface name")
        case 2: tr("port 0 is not valid for a proxy")
        case 3: tr("“\(name)” is not a valid proxy address")
        case 4: tr("“\(name)” is not a VPN service")
        case 5: tr("port 0 is not valid for a server")
        case 6: tr("port 53 belongs to DNS Protection and cannot be the port of a route")
        case 7: tr("“\(name)” is not a valid server address")
        case 8: tr("“\(name)” is not the address of one server")
        default: tr("this version of eNGF does not know the route kind “\(name)”")
        }
    }
}

extension RouteTarget {
    public func rewritten(port: UInt16) -> (host: String, port: UInt16)? {
        guard case .endpoint(let host, let own) = self else { return nil }
        return (host, own ?? port)
    }

    public func judgedAddress(reached: String?) -> String? {
        guard case .endpoint(let host, _) = self else { return nil }
        return IPAddress(host) == nil ? reached : host
    }

    static func readsAsNumber(_ host: String) -> Bool {
        var address = in_addr()
        return inet_aton(DomainName.normalize(host), &address) != 0
    }
}

public enum RouteUnavailable: String, Sendable, Codable, Hashable, CaseIterable {
    case direct
    case block
}

public enum ServiceClass: String, Sendable, Codable, Hashable, CaseIterable {
    case background, bestEffort, interactiveVideo, interactiveVoice, responsiveData, signaling

    public var title: String {
        switch self {
        case .background: tr("Background")
        case .bestEffort: tr("Best Effort")
        case .interactiveVideo: tr("Video")
        case .interactiveVoice: tr("Voice")
        case .responsiveData: tr("Responsive")
        case .signaling: tr("Signaling")
        }
    }
}

public struct RouteDecision: Sendable, Hashable {
    public var target: RouteTarget?
    public var primaryTarget: RouteTarget?
    public var ifUnavailable: RouteUnavailable
    public var serviceClass: ServiceClass?
    public var routeRuleID: UUID?
    public var classRuleID: UUID?
    public var speedLimit: SpeedLimit?

    public init(target: RouteTarget? = nil, ifUnavailable: RouteUnavailable = .direct, serviceClass: ServiceClass? = nil,
                routeRuleID: UUID? = nil, classRuleID: UUID? = nil, speedLimit: SpeedLimit? = nil, primaryTarget: RouteTarget? = nil) {
        self.target = target; self.primaryTarget = primaryTarget ?? target; self.ifUnavailable = ifUnavailable; self.serviceClass = serviceClass
        self.routeRuleID = routeRuleID; self.classRuleID = classRuleID
        self.speedLimit = speedLimit?.isActive == true ? speedLimit : nil
    }

    public func plan(for transport: TransportProtocol, availableInterfaces: Set<String>, relaysOpen: Int = 0, networks: RouteNetworks? = nil,
                     vpn: VPNServices? = nil, rewriteAdmitted: Bool = false, proxyRefused: Bool = false) -> RoutePlan {
        let current = networks.map { Array($0.current) } ?? []
        let plan = RuleWire.written {
            $0.optional(self) { $0.decision($1) }
            $0.byte(transport.wireCode); $0.count(relaysOpen); $0.interfaces(availableInterfaces)
            $0.optional(networks) { $0.networks(current, bound: $1.bound) }
            $0.optional(vpn) { $0.services($1) }
            $0.flag(rewriteAdmitted); $0.flag(proxyRefused)
        }.read(engf_route_plan)
        func relay(_ target: RouteTarget?, networks: Set<NetworkSignature>? = nil, vpn: VPNTunnel? = nil) -> RoutePlan {
            .relay(RelaySpec(target: target, serviceClass: serviceClass, fallsBackDirect: plan.falls_back, speedLimit: speedLimit,
                             requiredNetworks: networks, requiredVPN: vpn))
        }
        switch plan.way {
        case 1: return .direct
        case 2: return relay(nil)
        case 3: return target.map { relay($0) } ?? .block
        case 4: return primaryTarget.map { relay($0) } ?? .block
        case 5:
            guard case .profileNetwork(let id)? = target, current.indices.contains(Int(plan.place)), let bound = networks?.bound[id] else { return .block }
            return relay(.interface(name: current[Int(plan.place)].key), networks: bound)
        case 6:
            guard let services = vpn?.services, services.indices.contains(Int(plan.place)), let name = services[Int(plan.place)].interface else { return .block }
            return relay(.interface(name: name), vpn: VPNTunnel(serviceID: services[Int(plan.place)].id, interface: name))
        default: return .block
        }
    }
}

public struct RouteExit: Sendable, Hashable {
    public enum Sender: UInt8, Sendable, Hashable {
        case route
        case proxy
        case system
    }

    public var interface: NetworkInterface
    public var sender: Sender

    public init(interface: NetworkInterface, by sender: Sender = .route) { self.interface = interface; self.sender = sender }
}

public enum RoutePlan: Sendable, Hashable {
    case direct
    case block
    case relay(RelaySpec)
}

public struct RelaySpec: Sendable, Hashable {
    public var target: RouteTarget?
    public var serviceClass: ServiceClass?
    public var fallsBackDirect: Bool
    public var speedLimit: SpeedLimit?
    public var requiredNetworks: Set<NetworkSignature>?
    public var requiredVPN: VPNTunnel?

    public init(target: RouteTarget?, serviceClass: ServiceClass?, fallsBackDirect: Bool, speedLimit: SpeedLimit? = nil,
                requiredNetworks: Set<NetworkSignature>? = nil, requiredVPN: VPNTunnel? = nil) {
        self.target = target; self.serviceClass = serviceClass; self.fallsBackDirect = fallsBackDirect; self.speedLimit = speedLimit
        self.requiredNetworks = requiredNetworks; self.requiredVPN = requiredVPN
    }

    public func keepsVPN(_ services: VPNServices?) -> Bool {
        guard let requiredVPN else { return true }
        return RuleWire.written {
            $0.optional(target) { $0.target($1) }
            $0.text(requiredVPN.serviceID); $0.text(requiredVPN.interface); $0.optional(services) { $0.services($1) }
        }.read(engf_route_keeps_tunnel)
    }

    public func keepsNetwork(_ current: [String: NetworkSignature]) -> Bool {
        guard let requiredNetworks else { return true }
        return RuleWire.written {
            $0.optional(target) { $0.target($1) }
            $0.networks(requiredNetworks); $0.list(current) { $0.text($1.key); $0.network($1.value) }
        }.read(engf_route_keeps_network)
    }

    public var directRetry: RelaySpec? {
        guard fallsBackDirect, target != nil else { return nil }
        return RelaySpec(target: nil, serviceClass: serviceClass, fallsBackDirect: false, speedLimit: speedLimit)
    }
}

public struct RouteNetworks: Sendable, Hashable {
    public var current: [String: NetworkSignature]
    public var bound: [UUID: Set<NetworkSignature>]

    public init(current: [String: NetworkSignature], bound: [UUID: Set<NetworkSignature>]) {
        self.current = current; self.bound = bound
    }

    public func interface(for profileID: UUID, among available: Set<String>) -> String? {
        let all = Array(current)
        let place = RuleWire.written { $0.identifier(profileID); $0.networks(all, bound: bound); $0.interfaces(available) }.read(engf_route_network)
        return all.indices.contains(Int(place)) ? all[Int(place)].key : nil
    }
}
