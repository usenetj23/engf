import ENGFRust
import Foundation

public enum RoutingTable {
    public static let maxRelays = 2_048

    public static func route(for request: ConnectionRequest, in engine: RuleEngine, now: Date = Date(),
                             isOpen: Bool = false, vpn: VPNRouting? = nil) -> RouteDecision? {
        guard engine.hasRelayRules else { return nil }
        return engine.core?.route(.init(request: request, vpn: vpn, now: now, isOpen: isOpen)).decision
    }

    public struct Judgement: Sendable {
        public var request: ConnectionRequest
        public var verdict: Verdict
        public var isOther: Bool
        public var vpnRule: UUID?
        public var isGuarded = false
        public var guardRule: UUID?
    }

    public static func judge(_ request: ConnectionRequest, alternativeHost: String?? = nil, socketProtocol: Int32? = nil, in engine: RuleEngine,
                             vpn: VPNRouting?, proxyActive: Bool, isStarterDoubted: Bool = false, now: Date = Date()) -> Judgement {
        let judged = judgeOnce(request, alternativeHost: alternativeHost, socketProtocol: socketProtocol, in: engine, vpn: vpn, proxyActive: proxyActive, now: now)
        guard isStarterDoubted, judged.verdict.action != .deny, !judged.isGuarded else { return judged }
        var unknown = request
        (unknown.app.responsible, unknown.app.ancestors) = (nil, nil)
        let without = judgeOnce(unknown, alternativeHost: alternativeHost, socketProtocol: socketProtocol, in: engine, vpn: vpn, proxyActive: proxyActive, now: now)
        return without.isGuarded || engine.isStricter(without.verdict, than: judged.verdict) ? without : judged
    }

    private static func judgeOnce(_ request: ConnectionRequest, alternativeHost: String??, socketProtocol: Int32?, in engine: RuleEngine,
                                  vpn: VPNRouting?, proxyActive: Bool, now: Date) -> Judgement {
        let question = RuleCore.RouteQuestion(request: request, alternativeHost: alternativeHost, socketProtocol: socketProtocol, isProxyActive: proxyActive,
                                              vpn: vpn, now: now)
        if let judged = engine.core?.judge(question) { return judged }
        var judged = Judgement(request: request, verdict: engine.evaluate(request, now: now), isOther: false)
        if let other = question.other {
            let verdict = engine.evaluate(other, now: now)
            if engine.isStricter(verdict, than: judged.verdict) { judged = Judgement(request: other, verdict: verdict, isOther: true) }
        }
        judged.isGuarded = engine.core != nil && engine.hasRelayRules && !proxyActive && request.direction == .outgoing
        return judged
    }

    public static func route(for request: ConnectionRequest, alternativeHost: String??, in engine: RuleEngine,
                             now: Date = Date(), isOpen: Bool = false, vpn: VPNRouting? = nil) -> (request: ConnectionRequest, decision: RouteDecision?) {
        let question = RuleCore.RouteQuestion(request: request, alternativeHost: alternativeHost, vpn: vpn, now: now, isOpen: isOpen)
        guard engine.hasRelayRules, let found = engine.core?.route(question) else { return (request, nil) }
        return (found.isOther ? question.other ?? request : request, found.decision)
    }

    public static func killSwitchForUnknownProgram(_ request: ConnectionRequest, alternativeHost: String?? = nil, in engine: RuleEngine) -> Rule? {
        guard engine.hasKillSwitchRoutes else { return nil }
        return engine.core?.killSwitchForUnknownProgram(.init(request: request, alternativeHost: alternativeHost, now: .distantPast))
    }

    public static let unknownInterface = "unknown"

    public static func shouldEndUnrelayed(_ request: ConnectionRequest, alternativeHost: String?? = nil, in engine: RuleEngine, now: Date = Date(),
                                          vpn: VPNRouting? = nil) -> Bool {
        isKillSwitch(route(for: request, alternativeHost: alternativeHost, in: engine, now: now, vpn: vpn).decision)
    }

    public static func allowsDatagram(to decision: RouteDecision?, relayTarget: RouteTarget?, openedBy: RouteDecision? = nil) -> Bool {
        datagram(.allows, decision, relayTarget, openedBy)
    }

    public static func deniesDatagram(_ request: ConnectionRequest, alternativeHost: String?? = nil, in engine: RuleEngine,
                                      now: Date = Date(), isOpen: Bool = false, vpn: VPNRouting? = nil) -> Bool {
        let question = RuleCore.RouteQuestion(request: request, alternativeHost: alternativeHost, vpn: vpn, now: now, isOpen: isOpen)
        if let core = engine.core { return core.deniesDatagram(question) }
        return ([request] + [question.other].compactMap { $0 }).contains { engine.evaluate($0, now: now, isOpen: isOpen).action == .deny }
    }

    public enum DatagramPath: UInt8, Sendable, Hashable {
        case otherServer
        case itself
        case fallback
    }

    public static func keepsDatagramPath(_ path: DatagramPath, decision: RouteDecision?, relayTarget: RouteTarget?, openedBy: RouteDecision? = nil) -> Bool {
        datagram(.keepsPath, decision, relayTarget, openedBy, path: path)
    }

    public static func plan(for request: ConnectionRequest, in engine: RuleEngine, availableInterfaces: Set<String>,
                            relaysOpen: Int, now: Date = Date()) -> RoutePlan {
        plan(route(for: request, in: engine, now: now), transport: request.transport, availableInterfaces: availableInterfaces,
             relaysOpen: relaysOpen)
    }

    public static func plan(_ decision: RouteDecision?, transport: TransportProtocol, availableInterfaces: Set<String>,
                            relaysOpen: Int, networks: RouteNetworks? = nil, vpn: VPNServices? = nil,
                            rewriteAdmitted: Bool = false, proxyRefused: Bool = false) -> RoutePlan {
        guard let decision else { return .direct }
        return decision.plan(for: transport, availableInterfaces: availableInterfaces, relaysOpen: relaysOpen, networks: networks, vpn: vpn,
                             rewriteAdmitted: rewriteAdmitted, proxyRefused: proxyRefused)
    }

    public static func admitsRewrite(_ request: ConnectionRequest, alternativeHost: String?? = nil, to target: RouteTarget,
                                     in engine: RuleEngine, now: Date = Date(), isOpen: Bool = false, vpn: VPNRouting? = nil) -> Bool {
        let question = RuleCore.RouteQuestion(request: request, alternativeHost: alternativeHost, vpn: vpn, now: now, isOpen: isOpen)
        return engine.core?.admitsRewrite(question, to: target) ?? false
    }

    public static func admittedExits(_ request: ConnectionRequest, alternativeHost: String?? = nil, among exits: [RouteExit],
                                     in engine: RuleEngine, now: Date = Date(), isOpen: Bool = false, vpn: VPNRouting? = nil) -> Set<RouteExit> {
        guard !exits.isEmpty else { return [] }
        let question = RuleCore.RouteQuestion(request: request, alternativeHost: alternativeHost, vpn: vpn, now: now, isOpen: isOpen)
        return engine.core?.admittedExits(question, among: exits) ?? []
    }

    public static func rewritesDatagram(to decision: RouteDecision?, relayTarget: RouteTarget?) -> Bool {
        datagram(.rewrites, decision, relayTarget, nil)
    }

    public static func shouldEnd(_ request: ConnectionRequest, relayedWith old: RouteDecision, requiredNetworks: Set<NetworkSignature>? = nil,
                                 in engine: RuleEngine, now: Date = Date(), vpn: VPNRouting? = nil) -> Bool {
        let question = RuleCore.RouteQuestion(request: request, vpn: vpn, now: now, isOpen: true)
        return engine.core?.shouldEnd(question, relayedWith: old, requiredNetworks: requiredNetworks) ?? true
    }

    private static func isKillSwitch(_ decision: RouteDecision?) -> Bool {
        decision?.target != nil && decision?.ifUnavailable == .block
    }

    private enum DatagramQuestion: UInt8 { case allows, rewrites, keepsPath }

    private static func datagram(_ question: DatagramQuestion, _ decision: RouteDecision?, _ relayTarget: RouteTarget?, _ openedBy: RouteDecision?,
                                 path: DatagramPath = .itself) -> Bool {
        RuleWire.written {
            $0.byte(path.rawValue)
            $0.optional(decision) { $0.decision($1) }; $0.optional(relayTarget) { $0.target($1) }; $0.optional(openedBy) { $0.decision($1) }
        }.read { engf_route_datagram(question.rawValue, $0, $1) }
    }
}
