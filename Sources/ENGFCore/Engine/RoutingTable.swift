import Foundation

public enum RoutingTable {
    public static let maxRelays = 2_048

    public static func route(for request: ConnectionRequest, in engine: RuleEngine, now: Date = Date(),
                             isOpen: Bool = false) -> RouteDecision? {
        let cfg = engine.configuration
        guard cfg.routingEnabled, cfg.filterEnabled, engine.hasRelayRules, request.direction == .outgoing,
              !isLoopback(request) else { return nil }
        let verdict = engine.evaluate(request, now: now, isOpen: isOpen)
        switch verdict.source {
        case .paused, .filterDisabled, .systemEssential: return nil
        default: break
        }
        guard verdict.action == .allow || verdict.action == .ask else { return nil }
        let allowing = engine.applicableRules(for: request, now: now).enumerated().filter { $0.element.action == .allow }
        let routeRule = strongest(allowing.filter { $0.element.routeVia != nil }, request: request, engine: engine)
        let classRule = strongest(allowing.filter { $0.element.serviceClass != nil }, request: request, engine: engine)
        let limit = engine.speedLimit(for: request)
        guard routeRule != nil || classRule != nil || limit != nil else { return nil }
        var target = routeRule?.routeVia
        if let routeRule, cfg.linkFallbacks.contains(routeRule.id), let fallback = routeRule.linkFallback {
            target = .interface(name: fallback.interface)
        }
        return RouteDecision(target: target, ifUnavailable: routeRule?.routeIfUnavailable ?? .direct,
                             serviceClass: classRule?.serviceClass, routeRuleID: routeRule?.id, classRuleID: classRule?.id,
                             speedLimit: limit, primaryTarget: routeRule?.routeVia)
    }

    public static func route(for request: ConnectionRequest, alternativeHost: String??, in engine: RuleEngine,
                             now: Date = Date()) -> (request: ConnectionRequest, decision: RouteDecision?) {
        guard case .some(let evidence) = alternativeHost else { return (request, route(for: request, in: engine, now: now)) }
        var other = request
        other.host = evidence
        let stricter = engine.evaluate(other, now: now).action.strictness > engine.evaluate(request, now: now).action.strictness
        let (chosen, rest) = stricter ? (other, request) : (request, other)
        let decision = route(for: chosen, in: engine, now: now)
        if !isKillSwitch(decision), let guarded = route(for: rest, in: engine, now: now), isKillSwitch(guarded) { return (rest, guarded) }
        return (chosen, decision)
    }

    public static func shouldEndUnrelayed(_ request: ConnectionRequest, in engine: RuleEngine, now: Date = Date()) -> Bool {
        isKillSwitch(route(for: request, in: engine, now: now))
    }

    public static func allowsDatagram(to decision: RouteDecision?, relayTarget: RouteTarget?) -> Bool {
        guard let decision, isKillSwitch(decision) else { return true }
        return decision.target == relayTarget || decision.primaryTarget == relayTarget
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
                            relaysOpen: Int, networks: RouteNetworks? = nil) -> RoutePlan {
        guard let decision else { return .direct }
        if relaysOpen >= maxRelays { return decision.ifUnavailable == .block ? .block : .direct }
        return decision.plan(for: transport, availableInterfaces: availableInterfaces, networks: networks)
    }

    public static func shouldEnd(_ request: ConnectionRequest, relayedWith old: RouteDecision, requiredNetworks: Set<NetworkSignature>? = nil,
                                 in engine: RuleEngine, now: Date = Date()) -> Bool {
        guard let current = route(for: request, in: engine, now: now, isOpen: true) else { return true }
        if let requiredNetworks, case .profileNetwork(let id)? = old.primaryTarget,
           engine.configuration.routeNetworks[id] != requiredNetworks { return true }
        return current.primaryTarget != old.primaryTarget || current.ifUnavailable != old.ifUnavailable || current.serviceClass != old.serviceClass
            || current.speedLimit != old.speedLimit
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
