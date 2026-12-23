import ENGFCore
import Foundation

func countedNoun(_ count: Int, _ one: String, _ many: String) -> String {
    "\(count) " + (count == 1 ? one : many)
}

enum RuleText {
    private static func appGroup(_ id: UUID, in appGroups: [AppGroup]) -> AppGroup? {
        appGroups.first { $0.id == id }
    }

    static func appName(_ matcher: AppMatcher, appGroups: [AppGroup]) -> String {
        AppDisplayName.resolve(matcher, appGroups: appGroups)
    }

    static func port(_ condition: RuleCondition) -> String {
        let port = condition.port.title
        return condition.transport == .any ? port : port + " " + condition.transport.title
    }

    static func identity(_ matcher: AppMatcher, appGroups: [AppGroup]) -> String {
        switch matcher {
        case .any:
            return "Applies to every application"
        case .group(let id):
            guard let members = appGroup(id, in: appGroups)?.members.count else { return "The application group no longer exists" }
            return countedNoun(members, "app", "apps") + " in this group"
        case .tag(let tag):
            let named = appGroups.filter { $0.tags.contains(tag) }
            return named.isEmpty ? "No application group has this tag"
                : "Every program in \(named.count) \(named.count == 1 ? "group" : "groups"): \(named.map(\.name).joined(separator: ", "))"
        case .developer(let d):
            return "Every program signed by team \(d.teamID)"
        case .appleServices:
            return ["Background services that are part of macOS, verified by Apple’s code signature.",
                    "Apps you open, web content and command line tools are not included."].joined(separator: " ")
        case .app(let ref):
            let (how, detail) = ref.identifyBy == .signature ? ("code signature", ref.bundleID) : ("path", ref.path)
            return "Matched by " + how + (detail.map { " (\($0))" } ?? "")
        }
    }
}

enum RuleSentence {
    static func countrySuffix(_ geo: GeoMatcher) -> String {
        guard geo != .any else { return "" }
        let countries = geo.codes.map { CountryCatalog.name(of: $0) }.formatted(.list(type: .or).locale(Locale(identifier: "en_US")))
        return geo.isExclusion ? " outside \(countries)" : " in \(countries)"
    }

    static func make(_ rule: Rule, appGroups: [AppGroup], lifetimePhrase: String? = nil, routeText: ((RouteTarget) -> String)? = nil,
                     serverText: ((ServerMatcher) -> String)? = nil) -> String {
        let c = rule.condition
        let subject = who(c.app, appGroups: appGroups)
        let verb = "to " + reach(c.direction)
        let starter = (c.verifiedOnly ? " from verified developers" : "") + (c.owner.map { " \($0.phrase)" } ?? "")
            + (c.script.map { " running \($0.name)" } ?? "")
            + (c.via.map { " started by \(AppDisplayName.resolve($0))\(c.viaAnyDepth == true ? " or by what it starts" : "")" } ?? "")
        let server = if case .group = c.server, let serverText { serverText(c.server) } else { peer(c.server) }
        var s = switch rule.action {
        case .allow: "Allow \(subject)\(starter) \(verb) \(server)"
        case .deny: "Deny \(subject)\(starter) \(verb) \(server)"
        case .ask: "Ask me when \(subject)\(starter) wants \(verb) \(server)"
        case .pass: "Note when \(subject)\(starter) wants \(verb) \(server)"
        }
        s += countrySuffix(c.geo)
        s += portPhrase(c.port, c.transport)
        if c.interface != .any { s += " via " + c.interface.displayTitle }
        if let activity = c.whileInterface { s += ", \(activity.phrase)" }
        if rule.coversHelpers == true { s += ", helpers included" }
        if let exit = rule.exitCountry { s += ", " + exit.phrase + (exit.whenUnknown == .allow ? ", allowed while unknown" : ", blocked while unknown") }
        switch rule.vpn {
        case .required?: s += ", only through a VPN"
        case .exempt?: s += ", also without a VPN"
        case nil: break
        }
        if let route = rule.routeVia {
            s += ", routed via \(routeText?(route) ?? route.phrase)" + (rule.routeIfUnavailable == .block ? " or else blocked" : "")
            if let fallback = rule.linkFallback, case .interface(let primary) = route { s += ", " + fallback.phrase(primary: primary) }
        }
        if let serviceClass = rule.serviceClass { s += ", with \(serviceClass.title) priority" }
        if rule.blocksUnlessAllowed == true { s += ", blocked unless I allow" }
        let until = lifetimePhrase ?? lifetime(rule.lifetime, app: c.app)
        return "\(s), \(until)."
    }

    static func lifetime(_ lifetime: RuleLifetime, app: AppMatcher) -> String {
        switch lifetime {
        case .forever:
            return "from now on"
        case .untilQuit:
            guard case .app(let ref) = app else { return "until the app quits" }
            return "until \(AppDisplayName.resolve(ref)) quits"
        case .untilRestart:
            return "until the next restart"
        case .untilLogout: return "until you log out"
        case .until(let end):
            return "until \(end.formatted(date: .abbreviated, time: .shortened))"
        }
    }

    private static func who(_ app: AppMatcher, appGroups: [AppGroup]) -> String {
        switch app {
        case .any: "any app"
        case .app(let ref): AppDisplayName.resolve(ref)
        case .group(let id):
            if let name = appGroups.first(where: { $0.id == id })?.name { "apps in the “\(name)” group" } else { "an app group that no longer exists" }
        case .tag(let tag): "apps in groups tagged “\(tag)”"
        case .appleServices: "macOS background services"
        case .developer(let d): "every app by \(d.name)"
        }
    }

    private static func reach(_ direction: DirectionMatcher) -> String {
        switch direction {
        case .outgoing: "connect to"
        case .incoming: "accept connections from"
        case .both: "exchange connections with"
        }
    }

    private static func peer(_ server: ServerMatcher) -> String {
        guard case .cidr(let range) = server else { return server.phrase }
        return range.isSingleAddress ? range.description : "any address in " + range.description
    }

    static func portPhrase(_ port: PortMatcher, _ transport: TransportMatcher) -> String {
        let ports: String? = switch port {
        case .any: nil
        case .single(let number): "on port \(number)"
        case .range(let low, let high): "on ports \(low) to \(high)"
        case .group: "on a port group"
        }
        let name = transport == .any ? nil : transport.title
        switch (ports, name) {
        case (nil, nil): return ""
        case (nil, let name?): return " over " + name
        case (let ports?, nil): return " " + ports
        case (let ports?, let name?): return " \(ports) (\(name))"
        }
    }
}
