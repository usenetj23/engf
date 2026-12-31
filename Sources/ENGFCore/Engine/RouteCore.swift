import ENGFRust
import Foundation
import os

extension RuleCore {
    struct RouteQuestion {
        var request: ConnectionRequest
        var alternativeHost: String?? = nil
        var socketProtocol: Int32? = nil
        var isProxyActive = false
        var vpn: VPNRouting? = nil
        var now: Date
        var isOpen = false

        var other: ConnectionRequest? {
            alternativeHost.map { host in
                var other = request
                other.host = host
                return other
            }
        }
    }

    private enum Answer: UInt8 { case unreadable, nothing, found }

    private static let routeLog = Logger(subsystem: FilterIPC.extensionBundleID, category: "routes")

    static let closed = RouteDecision(target: .unsupported(kind: ""), ifUnavailable: .block)

    private func ask<R>(_ q: RouteQuestion, _ body: (UnsafePointer<EngfAskedRoute>) -> R) -> R {
        let more = RuleWire.written {
            $0.aboutRoute(of: q.request.app, socketProtocol: q.socketProtocol, isProxyActive: q.isProxyActive, vpn: q.vpn) { tunnel in
                exitCountry(through: NetworkInterface(name: tunnel, kind: .vpn))
            }
        }
        return more.read { more, length in
            asking(q.request, now: q.now, isOpen: q.isOpen) { named in
                func asked(_ other: UnsafePointer<EngfAsked>?) -> R {
                    withUnsafePointer(to: EngfAskedRoute(named: named, other: other, more: more, more_length: length), body)
                }
                return q.other.map { asking($0, now: q.now, isOpen: q.isOpen) { asked($0) } } ?? asked(nil)
            }
        }
    }

    func route(_ q: RouteQuestion) -> (isOther: Bool, decision: RouteDecision?) {
        var found = EngfRouted()
        let answer = ask(q) { engf_rules_route(rules, $0, &found) }
        return (found.is_other, decision(answer, found))
    }

    func judge(_ q: RouteQuestion) -> RoutingTable.Judgement? {
        var found = EngfJudgement()
        guard ask(q, { engf_rules_judge(rules, $0, &found) }), var request = found.is_other ? q.other : q.request else { return nil }
        func rule(_ place: UInt32) -> UUID? { configuration.rules.indices.contains(Int(place)) ? configuration.rules[Int(place)].id : nil }
        let vpnRule = rule(found.admission.rule)
        if found.admission.rule != UInt32.max {
            guard vpnRule != nil, let services = q.vpn?.services.services, services.indices.contains(Int(found.admission.service)),
                  let interface = services[Int(found.admission.service)].interface else { return nil }
            request.interface = NetworkInterface(name: interface, kind: .vpn)
        }
        guard let verdict = verdict(found.decision, request: request) else { return nil }
        return RoutingTable.Judgement(request: request, verdict: verdict, isOther: found.is_other, vpnRule: vpnRule, isGuarded: found.is_guarded,
                                      guardRule: rule(found.guard.route))
    }

    func decision(_ answer: UInt8, _ found: EngfRouted) -> RouteDecision? {
        switch Answer(rawValue: answer) {
        case .nothing: return nil
        case .found:
            func rule(_ place: UInt32) -> Rule? { configuration.rules.indices.contains(Int(place)) ? configuration.rules[Int(place)] : nil }
            let (route, asked) = (rule(found.route), rule(found.class_rule))
            let target: RouteTarget?
            switch found.target {
            case 0: target = nil
            case 1: target = route?.routeVia
            case 2: target = route?.linkFallback.map { .interface(name: $0.interface) }
            default: target = .unsupported(kind: "vpn")
            }
            guard found.target == 0 || (target != nil && route != nil) else { break }
            let limit = configuration.speedLimits.indices.contains(Int(found.limit)) ? configuration.speedLimits[Int(found.limit)] : nil
            return RouteDecision(target: target, ifUnavailable: route?.routeIfUnavailable ?? .direct, serviceClass: asked?.serviceClass, routeRuleID: route?.id,
                                 classRuleID: asked?.id, speedLimit: limit, primaryTarget: found.target == 2 ? route?.routeVia : target)
        default: break
        }
        Self.routeLog.fault("The Rust library gave no answer about a route: the connection is closed")
        return Self.closed
    }

    func killSwitchForUnknownProgram(_ q: RouteQuestion) -> Rule? {
        var place: UInt32 = 0
        switch Answer(rawValue: ask(q) { engf_rules_unknown_program_kill_switch(rules, $0, &place) }) {
        case .nothing: return nil
        case .found where configuration.rules.indices.contains(Int(place)): return configuration.rules[Int(place)]
        default: return configuration.rules.first { $0.isEnabled && $0.routeVia != nil && $0.routeIfUnavailable == .block }
        }
    }

    func shouldEnd(_ q: RouteQuestion, relayedWith old: RouteDecision, requiredNetworks: Set<NetworkSignature>?) -> Bool {
        RuleWire.written { $0.decision(old); $0.optional(requiredNetworks) { $0.networks($1) } }.read { opened, length in
            ask(q) { engf_rules_should_end(rules, $0, opened, length) }
        }
    }

    func deniesDatagram(_ q: RouteQuestion) -> Bool { ask(q) { engf_rules_denies_datagram(rules, $0) } }

    func admitsRewrite(_ q: RouteQuestion, to target: RouteTarget) -> Bool {
        RuleWire.written { $0.target(target) }.read { target, length in ask(q) { engf_rules_admits_rewrite(rules, $0, target, length) } }
    }

    func admittedExits(_ q: RouteQuestion, among exits: [RouteExit]) -> Set<RouteExit> {
        var admitted = [Bool](repeating: false, count: exits.count)
        let isAnswered = RuleWire.written {
            $0.list(exits) { w, exit in
                w.text(exit.interface.name); w.byte(exit.interface.kind.wireCode); w.optionalText(exitCountry(through: exit.interface)); w.byte(exit.sender.rawValue)
            }
        }.read { bytes, length in ask(q) { engf_rules_admitted_exits(rules, $0, bytes, length, &admitted, exits.count) } }
        return isAnswered ? Set(zip(exits, admitted).filter(\.1).map(\.0)) : []
    }
}
