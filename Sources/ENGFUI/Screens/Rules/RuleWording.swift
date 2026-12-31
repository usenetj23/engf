import ENGFCore
import Foundation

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
            return tr("Applies to every application")
        case .group(let id):
            guard let members = appGroup(id, in: appGroups)?.members.count else { return tr("The application group no longer exists") }
            return tr("\(members) apps in this group")
        case .tag(let tag):
            let named = appGroups.filter { $0.tags.contains(tag) }
            return named.isEmpty ? tr("No application group has this tag")
                : tr("Every program in \(named.count) groups: \(named.map(\.name).joined(separator: ", "))")
        case .developer(let d):
            return tr("Every program signed by team \(d.teamID)")
        case .appleServices:
            return tr("Background services that are part of macOS, verified by Apple’s code signature. Apps you open, web content and command line tools are not included.")
        case .app(let ref):
            if ref.identifyBy == .signature { return ref.bundleID.map { tr("Matched by code signature (\($0))") } ?? tr("Matched by code signature") }
            return ref.path.map { tr("Matched by path (\($0))") } ?? tr("Matched by path")
        }
    }
}

enum RuleSentence {
    static func server(_ server: String, in geo: GeoMatcher) -> String {
        guard geo != .any else { return server }
        let countries = geo.codes.map { CountryCatalog.name(of: $0) }.formatted(.list(type: .or).locale(Localization.locale))
        return geo.isExclusion ? tr("\(server) outside \(countries)") : tr("\(server) in \(countries)")
    }

    static func make(_ rule: Rule, appGroups: [AppGroup], lifetimePhrase: String? = nil, routeText: ((RouteTarget) -> String)? = nil,
                     serverText: ((ServerMatcher) -> String)? = nil) -> String {
        let c = rule.condition
        let named = if case .group = c.server, let serverText { serverText(c.server) } else { peer(c.server) }
        var place = server(named, in: c.geo) + portPhrase(c.port, c.transport)
        if c.interface != .any { place = tr("\(place) via \(c.interface.displayTitle)") }
        let main = clause(rule.action, c.direction, program: program(c, appGroups: appGroups), server: place)
        let until = lifetimePhrase ?? lifetime(rule.lifetime, app: c.app)
        return ([main] + conditions(rule, routeText: routeText) + [until]).joined(separator: Localization.comma) + Localization.fullStop
    }

    private static func clause(_ action: RuleAction, _ direction: DirectionMatcher, program: String, server: String) -> String {
        switch (action, direction) {
        case (.allow, .outgoing): tr("Allow \(program) to connect to \(server)")
        case (.allow, .incoming): tr("Allow \(program) to accept connections from \(server)")
        case (.allow, .both): tr("Allow \(program) to exchange connections with \(server)")
        case (.deny, .outgoing): tr("Deny \(program) to connect to \(server)")
        case (.deny, .incoming): tr("Deny \(program) to accept connections from \(server)")
        case (.deny, .both): tr("Deny \(program) to exchange connections with \(server)")
        case (.ask, .outgoing): tr("Ask me when \(program) wants to connect to \(server)")
        case (.ask, .incoming): tr("Ask me when \(program) wants to accept connections from \(server)")
        case (.ask, .both): tr("Ask me when \(program) wants to exchange connections with \(server)")
        case (.pass, .outgoing): tr("Note when \(program) wants to connect to \(server)")
        case (.pass, .incoming): tr("Note when \(program) wants to accept connections from \(server)")
        case (.pass, .both): tr("Note when \(program) wants to exchange connections with \(server)")
        }
    }

    private static func conditions(_ rule: Rule, routeText: ((RouteTarget) -> String)?) -> [String] {
        var out: [String] = []
        if let activity = rule.condition.whileInterface { out.append(shown(activity.phrase)) }
        if rule.coversHelpers == true { out.append(tr("helpers included")) }
        if let exit = rule.exitCountry {
            let countries = exit.countries.map { CountryCatalog.name(of: $0) }.joined(separator: ", ")
            out.append(exit.whenUnknown == .allow ? tr("only when leaving through \(countries), allowed while unknown")
                       : tr("only when leaving through \(countries), blocked while unknown"))
        }
        switch rule.vpn {
        case .required?: out.append(tr("only through a VPN"))
        case .exempt?: out.append(tr("also without a VPN"))
        case nil: break
        }
        if let route = rule.routeVia {
            let target = routeText?(route) ?? shown(route.phrase)
            out.append(rule.routeIfUnavailable == .block ? tr("routed via \(target) or else blocked") : tr("routed via \(target)"))
            if let fallback = rule.linkFallback, case .interface(let primary) = route { out.append(shown(fallback.phrase(primary: primary))) }
        }
        if let serviceClass = rule.serviceClass { out.append(tr("with \(serviceClass.title) priority")) }
        if rule.blocksUnlessAllowed == true { out.append(tr("blocked unless I allow")) }
        return out
    }

    static func lifetime(_ lifetime: RuleLifetime, app: AppMatcher) -> String {
        switch lifetime {
        case .forever: return tr("from now on")
        case .untilQuit:
            guard case .app(let ref) = app else { return tr("until the app quits") }
            return tr("until \(AppDisplayName.resolve(ref)) quits")
        case .untilRestart: return tr("until the next restart")
        case .untilLogout: return tr("until you log out")
        case .until(let end): return tr("until \(end.formatted(date: .abbreviated, time: .shortened))")
        }
    }

    static func duration(_ remember: AlertDecision.Remember) -> String? {
        switch remember {
        case .minute1: tr("for 1 minute")
        case .minutes5: tr("for 5 minutes")
        case .minutes10: tr("for 10 minutes")
        case .minutes15: tr("for 15 minutes")
        case .minutes30: tr("for 30 minutes")
        case .hour: tr("for 1 hour")
        case .hours2: tr("for 2 hours")
        case .day: tr("for 24 hours")
        case .week: tr("for 1 week")
        case .days30: tr("for 30 days")
        case .once, .untilLogout, .untilRestart, .untilQuit, .forever: nil
        }
    }

    private static func program(_ c: RuleCondition, appGroups: [AppGroup]) -> String {
        var name = who(c.app, appGroups: appGroups)
        if c.verifiedOnly { name = tr("\(name) from verified developers") }
        switch c.owner {
        case .system?: name = tr("\(name) run by the system")
        case .user(let id)? where id == getuid(): name = tr("\(name) run by you")
        case .user(let id)?: name = tr("\(name) run by \(LocalUsers.name(for: id))")
        case nil: break
        }
        if let script = c.script { name = tr("\(name) running \(script.name)") }
        if let via = c.via.map(AppDisplayName.resolve) {
            name = c.viaAnyDepth == true ? tr("\(name) started by \(via) or by what it starts") : tr("\(name) started by \(via)")
        }
        return name
    }

    private static func who(_ app: AppMatcher, appGroups: [AppGroup]) -> String {
        switch app {
        case .any: tr("any app")
        case .app(let ref): AppDisplayName.resolve(ref)
        case .group(let id):
            if let name = appGroups.first(where: { $0.id == id })?.name { tr("apps in the “\(name)” group") } else { tr("an app group that no longer exists") }
        case .tag(let tag): tr("apps in groups tagged “\(tag)”")
        case .appleServices: tr("macOS background services")
        case .developer(let d): tr("every app by \(d.name)")
        }
    }

    private static func peer(_ server: ServerMatcher) -> String {
        guard case .cidr(let range) = server else { return shown(server.phrase) }
        return range.isSingleAddress ? range.description : tr("any address in \(range.description)")
    }

    static func portPhrase(_ port: PortMatcher, _ transport: TransportMatcher) -> String {
        let ports: String? = switch port {
        case .any: nil
        case .single(let number): tr("on port \(String(number))")
        case .range(let low, let high): tr("on ports \(String(low)) to \(String(high))")
        case .group: tr("on a port group")
        }
        let name = transport == .any ? nil : transport.title
        switch (ports, name) {
        case (nil, nil): return ""
        case (nil, let name?): return " " + tr("over \(name)")
        case (let ports?, nil): return " " + ports
        case (let ports?, let name?): return " \(ports) (\(name))"
        }
    }
}
