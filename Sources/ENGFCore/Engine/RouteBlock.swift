import Foundation

extension RuleWire {
    mutating func target(_ target: RouteTarget) {
        switch target {
        case .interface(let name): byte(0); text(name)
        case .socks5(let host, let port): byte(1); text(host); number(port)
        case .httpConnect(let host, let port): byte(2); text(host); number(port)
        case .profileNetwork(let id): byte(3); identifier(id)
        case .vpn(let service): byte(4); optionalText(service)
        case .endpoint(let host, let port): byte(5); text(host); optional(port) { $0.number($1) }; flag(RouteTarget.readsAsNumber(host))
        case .unsupported(let kind): byte(6); text(kind)
        }
    }

    mutating func decision(_ d: RouteDecision) {
        optional(d.target) { $0.target($1) }; optional(d.primaryTarget) { $0.target($1) }
        flag(d.ifUnavailable == .block); serviceClass(d.serviceClass)
        optional(d.speedLimit) { $0.rates($1) }; optional(d.routeRuleID) { $0.identifier($1) }
    }

    private mutating func serviceClass(_ value: ServiceClass?) {
        byte(value.flatMap(ServiceClass.allCases.firstIndex).map { UInt8($0 + 1) } ?? 0)
    }

    private mutating func rates(_ limit: SpeedLimit) {
        optional(limit.downBytesPerSecond) { $0.number(Int64($1)) }; optional(limit.upBytesPerSecond) { $0.number(Int64($1)) }
    }

    mutating func network(_ network: NetworkSignature) {
        raw([UInt8(clamping: network.subnet.prefixLength)] + network.subnet.network.bytes + Array(network.gatewayMAC.utf8))
    }

    mutating func networks(_ networks: Set<NetworkSignature>) { list(networks) { $0.network($1) } }

    mutating func networks(_ current: [(key: String, value: NetworkSignature)], bound: [UUID: Set<NetworkSignature>]) {
        list(current) { $0.text($1.key); $0.network($1.value) }
        list(bound) { $0.identifier($1.key); $0.networks($1.value) }
    }

    mutating func services(_ services: VPNServices, exit: (String) -> String? = { _ in nil }) {
        list(services.services) { w, service in
            w.text(service.id); w.optionalText(service.interface); w.optionalText(service.interface.flatMap(exit))
        }
    }

    mutating func interfaces(_ names: Set<String>) { list(names) { $0.text($1) } }

    mutating func routes(_ c: RuleEngine.Configuration) {
        flag(c.routingEnabled)
        flag(c.rules.contains { if case .vpn? = $0.routeVia { true } else { false } })
        list(c.routeNetworks) { $0.identifier($1.key); $0.networks($1.value) }
        list(c.speedLimits) { $0.rates($1) }
        list(c.rules) { w, rule in
            w.optional(rule.asksForRelay || rule.routeVia != nil ? rule : nil) { w, rule in
                w.optional(rule.routeVia) { $0.target($1) }
                w.flag(rule.routeVia != nil && rule.routeIfUnavailable == .block); w.serviceClass(rule.serviceClass)
                w.optionalText(c.linkFallbacks.contains(rule.id) ? rule.linkFallback?.interface : nil)
                w.flag(rule.isPriority)
            }
        }
    }

    mutating func aboutRoute(of app: AppIdentity, socketProtocol: Int32?, isProxyActive: Bool, vpn: VPNRouting?, exit: (String) -> String?) {
        list([app.bundleID, app.signing.identifier, app.containerBundleID].compactMap { $0 }) { $0.text($1) }
        optional(socketProtocol) { $0.number(UInt32(bitPattern: $1)) }
        flag(isProxyActive)
        optional(vpn) { w, vpn in
            w.services(vpn.services, exit: exit)
            w.list(vpn.clients.compactMap { client in client.matcher.map { (client.ports, $0) } }) { w, client in
                switch client.1 {
                case .cidr(let range): w.flag(true); w.range(range)
                case .host(let name): w.flag(false); w.text(DomainName.normalize(name))
                default: w.flag(false); w.text("")
                }
                w.list(client.0) { $0.number($1) }
            }
            w.list(vpn.providers) { $0.text($1) }
        }
    }
}
