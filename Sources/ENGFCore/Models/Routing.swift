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

    public var phrase: String {
        switch self {
        case .interface(let name): name
        case .socks5(let host, let port): "SOCKS5 proxy \(Self.hostPort(host, port))"
        case .httpConnect(let host, let port): "HTTP proxy \(Self.hostPort(host, port))"
        case .profileNetwork: "a known network"
        case .vpn(nil): "any VPN"
        case .vpn: "a VPN"
        case .endpoint(let host, let port?): "server \(Self.hostPort(host, port))"
        case .endpoint(let host, nil): "server \(host)"
        case .unsupported: "a route this version does not know"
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
        switch self {
        case .interface, .profileNetwork, .vpn, .endpoint: transport == .tcp || transport.wireProtocol == .udp
        case .socks5, .httpConnect: transport == .tcp
        case .unsupported: false
        }
    }

    public var problem: String? {
        switch self {
        case .interface(let name):
            let valid = !name.isEmpty && name.count <= 15 && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
            return valid ? nil : "“\(name)” is not an interface name"
        case .socks5(let host, let port), .httpConnect(let host, let port):
            if port == 0 { return "port 0 is not valid for a proxy" }
            if IPAddress(host) == nil, !DomainName.isValid(host) { return "“\(host)” is not a valid proxy address" }
            return nil
        case .profileNetwork, .vpn(nil): return nil
        case .vpn(let id?):
            return VPNServices.isValidID(id) ? nil : "“\(id)” is not a VPN service"
        case .endpoint(let host, let port): return Self.serverProblem(host, port)
        case .unsupported(let kind): return "this version of eNGF does not know the route kind “\(kind)”"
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

    private static func readsAsNumber(_ host: String) -> Bool {
        var address = in_addr()
        return inet_aton(DomainName.normalize(host), &address) != 0
    }

    private static func serverProblem(_ host: String, _ port: UInt16?) -> String? {
        if port == 0 { return "port 0 is not valid for a server" }
        if port == 53 { return "port 53 belongs to DNS Protection and cannot be the port of a route" }
        guard let address = IPAddress(host) else {
            return DomainName.isValid(host) && !readsAsNumber(host) ? nil : "“\(host)” is not a valid server address"
        }
        let names = address.isMulticast || address.isBroadcast || address.bytes.allSatisfy { $0 == 0 }
        return names ? "“\(host)” is not the address of one server" : nil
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
        case .background: "Background"
        case .bestEffort: "Best Effort"
        case .interactiveVideo: "Video"
        case .interactiveVoice: "Voice"
        case .responsiveData: "Responsive"
        case .signaling: "Signaling"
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

    public func plan(for transport: TransportProtocol, availableInterfaces: Set<String>, networks: RouteNetworks? = nil,
                     vpn: VPNServices? = nil, rewriteAdmitted: Bool = false) -> RoutePlan {
        guard var target else { return classOnly(transport) }
        if case .vpn(let id) = target {
            guard target.carries(transport), target.problem == nil, let vpn,
                  let tunnel = vpn.tunnel(for: id, among: availableInterfaces) else { return unavailable(transport) }
            return .relay(RelaySpec(target: .interface(name: tunnel.interface), serviceClass: serviceClass, fallsBackDirect: ifUnavailable == .direct,
                                    speedLimit: transport == .tcp ? speedLimit : nil, requiredVPN: tunnel))
        }
        if case .profileNetwork(let id) = target {
            guard target.carries(transport), let networks, let name = networks.interface(for: id, among: availableInterfaces),
                  let required = networks.bound[id] else { return unavailable(transport) }
            return .relay(RelaySpec(target: .interface(name: name), serviceClass: serviceClass, fallsBackDirect: ifUnavailable == .direct,
                                    speedLimit: transport == .tcp ? speedLimit : nil, requiredNetworks: required))
        }
        if case .interface(let name) = target, !availableInterfaces.contains(name), let primary = primaryTarget, primary != target {
            target = primary
        }
        var usable = target.carries(transport) && target.problem == nil
        if case .interface(let name) = target, !availableInterfaces.contains(name) { usable = false }
        if case .endpoint = target, !rewriteAdmitted { usable = false }
        guard usable else { return unavailable(transport) }
        return .relay(RelaySpec(target: target, serviceClass: serviceClass, fallsBackDirect: ifUnavailable == .direct, speedLimit: transport == .tcp ? speedLimit : nil))
    }

    public func unavailable(_ transport: TransportProtocol) -> RoutePlan {
        if ifUnavailable == .block { return .block }
        return classOnly(transport)
    }

    private func classOnly(_ transport: TransportProtocol) -> RoutePlan {
        guard transport == .tcp, serviceClass != nil || speedLimit != nil else { return .direct }
        return .relay(RelaySpec(target: nil, serviceClass: serviceClass, fallsBackDirect: true, speedLimit: speedLimit))
    }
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
        guard let services, case .interface(let name)? = target, name == requiredVPN.interface else { return false }
        return services.interface(of: requiredVPN.serviceID) == requiredVPN.interface
    }

    public func keepsNetwork(_ current: [String: NetworkSignature]) -> Bool {
        guard let requiredNetworks else { return true }
        guard case .interface(let name)? = target, let now = current[name] else { return false }
        return requiredNetworks.contains(now)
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
        guard let networks = bound[profileID], !networks.isEmpty else { return nil }
        return current.filter { available.contains($0.key) && networks.contains($0.value) }.keys.min()
    }
}
