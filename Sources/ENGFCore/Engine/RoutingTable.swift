import Foundation

public enum RoutingTable {
    public static let maxRelays = 2_048

    public static func route(for request: ConnectionRequest, in engine: RuleEngine, now: Date = Date(),
                             isOpen: Bool = false, vpn: VPNRouting? = nil) -> RouteDecision? {
        let cfg = engine.configuration
        guard cfg.routingEnabled, cfg.filterEnabled, engine.hasRelayRules, request.direction == .outgoing,
              !isLoopback(request) else { return nil }
        let admission = vpn.flatMap { throughVPN(request, in: engine, vpn: $0, proxyActive: true, now: now) }
        let request = admission?.request ?? request
        let verdict = engine.evaluate(request, now: now, isOpen: isOpen)
        switch verdict.source {
        case .paused, .filterDisabled, .systemEssential: return nil
        default: break
        }
        guard verdict.action == .allow || verdict.action == .ask else { return nil }
        let allowing = engine.applicableRules(for: request, now: now).enumerated().filter { $0.element.action == .allow }
        let routeRule = admission?.rule ?? vpnRoute(strongest(routing(request, allowing: allowing, engine: engine, now: now), request: request, engine: engine),
                                                    allowing: allowing.map(\.element), request: request, engine: engine, vpn: vpn)
        let classRule = strongest(allowing.filter { $0.element.serviceClass != nil }, request: request, engine: engine)
        let limit = engine.speedLimit(for: request)
        guard routeRule != nil || classRule != nil || limit != nil else { return nil }
        let primary: RouteTarget? = if case .vpn? = routeRule?.routeVia, !cfg.routeViaVPN { .unsupported(kind: "vpn") } else { routeRule?.routeVia }
        var target = primary
        if let routeRule, cfg.linkFallbacks.contains(routeRule.id), let fallback = routeRule.linkFallback {
            target = .interface(name: fallback.interface)
        }
        return RouteDecision(target: target, ifUnavailable: routeRule?.routeIfUnavailable ?? .direct,
                             serviceClass: classRule?.serviceClass, routeRuleID: routeRule?.id, classRuleID: classRule?.id,
                             speedLimit: limit, primaryTarget: primary)
    }

    public struct VPNAdmission: Sendable {
        public var request: ConnectionRequest
        public var tunnel: VPNTunnel
        public var rule: Rule
    }

    public static func throughVPN(_ request: ConnectionRequest, socketProtocol: Int32? = nil, in engine: RuleEngine, vpn: VPNRouting?,
                                  proxyActive: Bool, now: Date = Date()) -> VPNAdmission? {
        let cfg = engine.configuration
        guard proxyActive, let vpn, engine.hasVPNRouteRules, cfg.routingEnabled, cfg.filterEnabled,
              request.direction == .outgoing, request.interface.kind != .vpn, !isLoopback(request),
              reachesProxy(request, socketProtocol: socketProtocol) else { return nil }
        if let pause = cfg.pause, !cfg.lockdown, pause.isActive(at: now) { return nil }
        let allowing = engine.applicableRules(for: request, now: now).enumerated().filter { $0.element.action == .allow }
        guard let rule = vpnRoute(strongest(routing(request, allowing: allowing, engine: engine, now: now), request: request, engine: engine),
                                  allowing: allowing.map(\.element), request: request, engine: engine, vpn: vpn),
              case .vpn(let serviceID)? = rule.routeVia, rule.routeIfUnavailable == .block,
              let tunnel = vpn.services.tunnel(for: serviceID, among: Set(vpn.services.connected.compactMap(\.interface))) else { return nil }
        var through = request
        through.interface = NetworkInterface(name: tunnel.interface, kind: .vpn)
        return VPNAdmission(request: through, tunnel: tunnel, rule: rule)
    }

    static func reachesProxy(_ request: ConnectionRequest, socketProtocol: Int32?) -> Bool {
        let derived: Int32? = request.transport == .tcp ? IPPROTO_TCP : request.transport.wireProtocol == .udp ? IPPROTO_UDP : nil
        guard let proto = socketProtocol ?? derived, proto == IPPROTO_TCP || proto == IPPROTO_UDP, proto == derived else { return false }
        return request.port != 53
    }

    public static func unguardedKillSwitch(_ request: ConnectionRequest, socketProtocol: Int32? = nil, in engine: RuleEngine,
                                           now: Date = Date()) -> RouteDecision? {
        guard engine.hasRelayRules, reachesProxy(request, socketProtocol: socketProtocol) else { return nil }
        let decision = route(for: request, in: engine, now: now)
        return isKillSwitch(decision) ? decision : nil
    }

    private static func routing(_ request: ConnectionRequest, allowing: [(offset: Int, element: Rule)], engine: RuleEngine, now: Date) -> [(offset: Int, element: Rule)] {
        let own = allowing.filter { $0.element.routeVia != nil }
        guard request.app.containerBundleID != nil, own.allSatisfy({ $0.element.condition.app == .any }) else { return own }
        return engine.binding(request, now: now).enumerated().filter { $0.element.action == .allow && $0.element.routeVia != nil }
    }

    private static func vpnRoute(_ rule: Rule?, allowing: [Rule], request: ConnectionRequest, engine: RuleEngine, vpn: VPNRouting?) -> Rule? {
        guard let rule, case .vpn? = rule.routeVia else { return rule }
        if allowing.contains(where: { $0.vpn == .exempt }) { return nil }
        if isVPNProgram(request.app, providers: vpn?.providers ?? []) { return nil }
        return isVPNClient(request, clients: vpn?.clients ?? [], engine: engine) ? nil : rule
    }

    static func isVPNProgram(_ app: AppIdentity, providers: Set<String>) -> Bool {
        if app.path.contains(".systemextension/") { return true }
        let ids = [app.bundleID, app.signing.identifier, app.containerBundleID].compactMap { $0 }
        return ids.contains { id in providers.contains { id == $0 || id.hasPrefix($0 + ".") } }
    }

    static func isVPNClient(_ request: ConnectionRequest, clients: [VPNServer], engine: RuleEngine) -> Bool {
        clients.contains { client in
            guard client.ports.contains(request.port), let matcher = client.matcher else { return false }
            return engine.serverMatches(matcher, request)
        }
    }

    public static func route(for request: ConnectionRequest, alternativeHost: String??, in engine: RuleEngine,
                             now: Date = Date(), isOpen: Bool = false, vpn: VPNRouting? = nil) -> (request: ConnectionRequest, decision: RouteDecision?) {
        guard case .some(let evidence) = alternativeHost else {
            return (request, route(for: request, in: engine, now: now, isOpen: isOpen, vpn: vpn))
        }
        var other = request
        other.host = evidence
        let stricter = engine.evaluate(other, now: now, isOpen: isOpen).action.strictness
            > engine.evaluate(request, now: now, isOpen: isOpen).action.strictness
        let (chosen, rest) = stricter ? (other, request) : (request, other)
        let decision = route(for: chosen, in: engine, now: now, isOpen: isOpen, vpn: vpn)
        if !isKillSwitch(decision), let guarded = route(for: rest, in: engine, now: now, isOpen: isOpen, vpn: vpn), isKillSwitch(guarded) { return (rest, guarded) }
        return (chosen, decision)
    }

    public static func killSwitchForUnknownProgram(_ request: ConnectionRequest, alternativeHost: String?? = nil, in engine: RuleEngine) -> Rule? {
        guard engine.hasKillSwitchRoutes, engine.configuration.routingEnabled, engine.configuration.filterEnabled,
              request.direction == .outgoing, !isLoopback(request) else { return nil }
        var requests = [request]
        if case .some(let other) = alternativeHost, other != request.host {
            var named = request
            named.host = other
            requests.append(named)
        }
        return engine.configuration.rules.first { rule in
            guard rule.isEnabled, rule.asksForRelay, rule.routeVia != nil, rule.routeIfUnavailable == .block,
                  engine.activeGroupIDs.contains(rule.groupID) else { return false }
            return requests.contains { couldMatch(rule.condition, $0, in: engine) }
        }
    }

    private static func couldMatch(_ rule: RuleCondition, _ request: ConnectionRequest, in engine: RuleEngine) -> Bool {
        var condition = rule
        condition.app = .any
        condition.verifiedOnly = false
        condition.owner = nil
        condition.script = nil
        condition.via = nil
        condition.viaAnyDepth = nil
        if request.host == nil, namesAHost(condition.server, in: engine) { condition.server = .any }
        if case .group = condition.port { condition.port = .any }
        if request.interface.name == unknownInterface { condition.interface = .any }
        if engine.countryLookup == nil || request.ip.flatMap({ engine.countryLookup?($0) }) == nil { condition.geo = .any }
        return engine.matches(condition, request)
    }

    public static let unknownInterface = "unknown"

    private static func namesAHost(_ server: ServerMatcher, in engine: RuleEngine) -> Bool {
        switch server {
        case .host, .domain, .regex: true
        case .group(let id): engine.hostMatchers[id]?.contains { namesAHost($0, in: engine) } ?? false
        case .any, .cidr, .network, .unsupported: false
        }
    }

    public static func shouldEndUnrelayed(_ request: ConnectionRequest, in engine: RuleEngine, now: Date = Date(), vpn: VPNRouting? = nil) -> Bool {
        isKillSwitch(route(for: request, in: engine, now: now, vpn: vpn))
    }

    public static func allowsDatagram(to decision: RouteDecision?, relayTarget: RouteTarget?, openedBy: RouteDecision? = nil) -> Bool {
        guard let decision, isKillSwitch(decision) else { return true }
        if case .interface? = relayTarget, let openedBy, let rule = decision.routeRuleID, rule == openedBy.routeRuleID,
           decision.primaryTarget == openedBy.primaryTarget { return true }
        return decision.target == relayTarget || decision.primaryTarget == relayTarget
    }

    public static func deniesDatagram(_ request: ConnectionRequest, alternativeHost: String?? = nil, in engine: RuleEngine,
                                      now: Date = Date(), isOpen: Bool = false, vpn: VPNRouting? = nil) -> Bool {
        func isDenied(_ request: ConnectionRequest) -> Bool {
            let judged = vpn.flatMap { throughVPN(request, in: engine, vpn: $0, proxyActive: true, now: now) }?.request ?? request
            return engine.evaluate(judged, now: now, isOpen: isOpen).action == .deny
        }
        if isDenied(request) { return true }
        guard case .some(let evidence) = alternativeHost else { return false }
        var other = request
        other.host = evidence
        return isDenied(other)
    }

    public enum DatagramPath: Sendable, Hashable {
        case otherServer
        case itself
        case fallback
    }

    public static func keepsDatagramPath(_ path: DatagramPath, decision: RouteDecision?, relayTarget: RouteTarget?, openedBy: RouteDecision? = nil) -> Bool {
        let isRewritten = rewritesDatagram(to: decision, relayTarget: relayTarget)
        switch path {
        case .otherServer: return isRewritten
        case .fallback where isRewritten: return decision?.ifUnavailable == .direct
        case .itself, .fallback: return !isRewritten && allowsDatagram(to: decision, relayTarget: relayTarget, openedBy: openedBy)
        }
    }

    public static func ruleExpired(in engine: RuleEngine, since: Date, now: Date) -> Bool {
        guard engine.configuration.routingEnabled, engine.hasRelayRules else { return false }
        return engine.configuration.rules.contains { rule in
            guard rule.isEnabled, case .until(let end) = rule.lifetime else { return false }
            return end > since && end <= now
        }
    }

    public static func plan(for request: ConnectionRequest, in engine: RuleEngine, availableInterfaces: Set<String>,
                            relaysOpen: Int, now: Date = Date()) -> RoutePlan {
        plan(route(for: request, in: engine, now: now), transport: request.transport, availableInterfaces: availableInterfaces,
             relaysOpen: relaysOpen)
    }

    public static func plan(_ decision: RouteDecision?, transport: TransportProtocol, availableInterfaces: Set<String>,
                            relaysOpen: Int, networks: RouteNetworks? = nil, vpn: VPNServices? = nil,
                            rewriteAdmitted: Bool = false) -> RoutePlan {
        guard let decision else { return .direct }
        if relaysOpen >= maxRelays { return decision.ifUnavailable == .block ? .block : .direct }
        if decision.target == nil, transport != .tcp, relaysOpen >= maxRelays / 2 { return .direct }
        return decision.plan(for: transport, availableInterfaces: availableInterfaces, networks: networks, vpn: vpn,
                             rewriteAdmitted: rewriteAdmitted)
    }

    public static func admitsRewrite(_ request: ConnectionRequest, alternativeHost: String?? = nil, to target: RouteTarget,
                                     in engine: RuleEngine, now: Date = Date(), isOpen: Bool = false, vpn: VPNRouting? = nil) -> Bool {
        guard target.problem == nil, target.rewritten(port: request.port) != nil, request.port != 53 else { return false }
        var requests = [request]
        if case .some(let other) = alternativeHost {
            var named = request
            named.host = other
            requests.append(named)
        }
        return requests.allSatisfy { request in
            let verdict = engine.evaluate(request, now: now, isOpen: isOpen)
            if verdict.action != .allow {
                guard case .modeDefault = verdict.source else { return false }
            }
            return allowsDatagram(to: route(for: request, in: engine, now: now, isOpen: isOpen, vpn: vpn), relayTarget: target)
        }
    }

    public static func rewritesDatagram(to decision: RouteDecision?, relayTarget: RouteTarget?) -> Bool {
        guard let decision, let relayTarget, case .endpoint = relayTarget else { return false }
        return decision.target == relayTarget
    }

    public static func shouldEnd(_ request: ConnectionRequest, relayedWith old: RouteDecision, requiredNetworks: Set<NetworkSignature>? = nil,
                                 in engine: RuleEngine, now: Date = Date(), vpn: VPNRouting? = nil) -> Bool {
        guard let current = route(for: request, in: engine, now: now, isOpen: true, vpn: vpn) else { return true }
        if let requiredNetworks, case .profileNetwork(let id)? = old.primaryTarget,
           engine.configuration.routeNetworks[id] != requiredNetworks { return true }
        return current.primaryTarget != old.primaryTarget || current.ifUnavailable != old.ifUnavailable || current.serviceClass != old.serviceClass
            || !hasSameRates(current.speedLimit, old.speedLimit)
    }

    private static func hasSameRates(_ a: SpeedLimit?, _ b: SpeedLimit?) -> Bool {
        (a == nil) == (b == nil) && a?.downBytesPerSecond == b?.downBytesPerSecond && a?.upBytesPerSecond == b?.upBytesPerSecond
    }

    private static func isKillSwitch(_ decision: RouteDecision?) -> Bool {
        decision?.target != nil && decision?.ifUnavailable == .block
    }

    private static func isLoopback(_ request: ConnectionRequest) -> Bool {
        request.interface.kind == .loopback || request.ip.flatMap(IPAddress.init)?.isLoopback == true
    }

    private static func strongest(_ rules: [(offset: Int, element: Rule)], request: ConnectionRequest, engine: RuleEngine) -> Rule? {
        if let positions = engine.positions {
            return rules.min { a, b in
                let (pa, pb) = (positions[a.element.id] ?? .max, positions[b.element.id] ?? .max)
                return pa != pb ? pa < pb : a.offset < b.offset
            }?.element
        }
        return rules.min { a, b in
            if a.element.isPriority != b.element.isPriority { return a.element.isPriority }
            let (sa, sb) = (engine.specificity(of: a.element, for: request), engine.specificity(of: b.element, for: request))
            if sa != sb { return sa > sb }
            return a.offset < b.offset
        }?.element
    }
}
