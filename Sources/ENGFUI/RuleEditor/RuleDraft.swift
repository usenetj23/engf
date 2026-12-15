import Foundation
import ENGFCore

struct RuleDraft {
    enum AppKind: Hashable { case any, app, group, tag, developer, appleServices }
    enum ServerKind: Hashable { case any, domain, host, address, regex, group, network, unsupported }
    enum PortKind: Hashable { case any, single, range, group }
    enum InterfaceKind: Hashable { case any, kind, named }
    enum GeoKind: Hashable { case any, countries, except }
    enum RouteKind: Hashable { case none, interface, network, socks5, httpConnect, unsupported }
    enum LifetimeChoice: Hashable {
        case forever, untilQuit, untilRestart, untilLogout, until
        case duration(AlertDecision.Remember)
    }

    var base: Rule

    var action: RuleAction
    var appKind: AppKind
    var appRef: AppRef?
    var identifyBy: IdentifyBy
    var appGroupID: UUID?
    var appTag = ""
    var developer: DeveloperRef?
    var viaRef: AppRef?
    var script: ScriptRef?
    var owner: ProcessOwner?
    var whileInterface: InterfaceActivity?
    var verifiedOnly = false

    var direction: DirectionMatcher
    var serverKind: ServerKind
    var serverText: String
    var keptServer: ServerMatcher?
    var hostGroupID: UUID?
    var networkScope = NetworkScope.localNetwork
    var extras = RuleExtras()
    var portKind: PortKind
    var portGroupID: UUID?
    var portText: String
    var portEndText: String
    var transport: TransportMatcher
    var interfaceKind: InterfaceKind
    var interfaceType: NetworkInterface.Kind
    var interfaceName: String
    var geoKind: GeoKind
    var geoCodes: [String]

    var lifetime: LifetimeChoice
    var untilDate: Date
    var scheduleID: UUID?
    var scheduledAction: RuleAction?
    var blocksUnlessAllowed = false
    var coversHelpers = false
    var vpn: VPNPolicy?
    var exitCountries: [String]?
    var exitUnknown = WhenExitUnknown.block
    var routeKind = RouteKind.none
    var routeInterface = ""
    var routeProfileID: UUID?
    var proxyHost = ""
    var proxyPort = ""
    var keptRoute: RouteTarget?
    var routeIfUnavailable = RouteUnavailable.direct
    var fallbackOn = false
    var fallbackInterface = ""
    var fallbackLatency = String(RouteFallback.defaultLatencyMilliseconds)
    var fallbackLoss = String(RouteFallback.defaultLossPercent)
    var serviceClass: ServiceClass?
    var anyVersion = false
    var machineID: String?

    var groupID: UUID
    var name: String
    var notes: String
    var isEnabled: Bool
    var isPriority: Bool
    var allowUpdatesAtPath: Bool

    init(rule: Rule, now: Date = Date()) {
        base = rule
        action = rule.action
        let c = rule.condition
        viaRef = c.via
        script = c.script
        owner = c.owner
        whileInterface = c.whileInterface
        verifiedOnly = c.verifiedOnly
        switch c.app {
        case .any: appKind = .any; appRef = nil; appGroupID = nil; identifyBy = .signature
        case .app(let ref): appKind = .app; appRef = ref; appGroupID = nil; identifyBy = ref.identifyBy
        case .group(let id): appKind = .group; appRef = nil; appGroupID = id; identifyBy = .signature
        case .tag(let tag): appKind = .tag; appRef = nil; appGroupID = nil; appTag = tag; identifyBy = .signature
        case .appleServices: appKind = .appleServices; appRef = nil; appGroupID = nil; identifyBy = .signature
        case .developer(let d): appKind = .developer; developer = d; appRef = nil; appGroupID = nil; identifyBy = .signature
        }
        direction = c.direction
        switch c.server {
        case .any: serverKind = .any; serverText = ""
        case .domain(let d): serverKind = .domain; serverText = d
        case .host(let h): serverKind = .host; serverText = h
        case .cidr(let r): serverKind = .address; serverText = r.description
        case .regex(let pattern): serverKind = .regex; serverText = pattern
        case .group(let id): serverKind = .group; serverText = ""; hostGroupID = id
        case .network(let scope): serverKind = .network; serverText = ""; networkScope = scope
        case .unsupported: serverKind = .unsupported; serverText = ""; keptServer = c.server
        }
        switch c.port {
        case .any: portKind = .any; portText = ""; portEndText = ""
        case .single(let p): portKind = .single; portText = String(p); portEndText = ""
        case .range(let a, let b): portKind = .range; portText = String(a); portEndText = String(b)
        case .group(let id): portKind = .group; portText = ""; portEndText = ""; portGroupID = id
        }
        transport = c.transport
        switch c.interface {
        case .any: interfaceKind = .any; interfaceType = .wifi; interfaceName = ""
        case .kind(let k): interfaceKind = .kind; interfaceType = k; interfaceName = ""
        case .named(let n): interfaceKind = .named; interfaceType = .wifi; interfaceName = n
        }
        switch c.geo {
        case .any: geoKind = .any; geoCodes = []
        case .countries(let codes): geoKind = .countries; geoCodes = Set(codes.map { $0.uppercased() }).sorted()
        case .except(let codes): geoKind = .except; geoCodes = Set(codes.map { $0.uppercased() }).sorted()
        }
        switch rule.lifetime {
        case .forever: lifetime = .forever; untilDate = now.addingTimeInterval(86_400)
        case .untilQuit: lifetime = .untilQuit; untilDate = now.addingTimeInterval(86_400)
        case .untilRestart: lifetime = .untilRestart; untilDate = now.addingTimeInterval(86_400)
        case .untilLogout: lifetime = .untilLogout; untilDate = now.addingTimeInterval(86_400)
        case .until(let d): lifetime = .until; untilDate = d
        }
        scheduleID = rule.scheduleID
        scheduledAction = rule.scheduledAction
        blocksUnlessAllowed = rule.blocksUnlessAllowed == true
        coversHelpers = rule.coversHelpers == true
        vpn = rule.vpn
        exitCountries = rule.exitCountry.map { Set($0.countries).sorted() }
        exitUnknown = rule.exitCountry?.whenUnknown ?? .block
        switch rule.routeVia {
        case nil: routeKind = .none
        case .interface(let name)?: routeKind = .interface; routeInterface = name
        case .profileNetwork(let id)?: routeKind = .network; routeProfileID = id
        case .socks5(let host, let port)?: routeKind = .socks5; proxyHost = host; proxyPort = String(port)
        case .httpConnect(let host, let port)?: routeKind = .httpConnect; proxyHost = host; proxyPort = String(port)
        case .unsupported?: routeKind = .unsupported; keptRoute = rule.routeVia
        }
        routeIfUnavailable = rule.routeIfUnavailable ?? .direct
        if let fallback = rule.routeFallback {
            fallbackOn = true
            fallbackInterface = fallback.interface
            fallbackLatency = fallback.maxLatencyMilliseconds.map(String.init) ?? ""
            fallbackLoss = fallback.maxLossPercent.map(String.init) ?? ""
        }
        serviceClass = rule.serviceClass
        machineID = rule.machineID
        groupID = rule.groupID
        name = rule.name
        notes = rule.notes
        isEnabled = rule.isEnabled
        isPriority = rule.isPriority
        extras = rule.extras ?? RuleExtras()
        if case .app(let ref) = c.app { anyVersion = ref.identifyBy == .path && ref.path.map(VersionedPath.isPattern) == true }
        if case .app(let ref) = c.app { allowUpdatesAtPath = ref.identifyBy == .path && ref.pinnedHash == nil } else { allowUpdatesAtPath = false }
    }

    mutating func chooseStarter(_ ref: AppRef) {
        var ref = ref
        if ref.identifyBy == .path, let path = ref.path { ref.pinnedHash = ref.pinnedHash ?? codeHash(path) }
        viaRef = ref
    }

    mutating func chooseSchedule(_ id: UUID?) {
        if scheduleID == nil, id != nil { scheduledAction = action == .deny ? .allow : action == .pass ? nil : .deny }
        if id == nil { scheduledAction = nil }
        scheduleID = id
    }

    mutating func toggleExitCountry(_ code: String) {
        exitCountries = Set(exitCountries ?? []).symmetricDifference([code.uppercased()]).sorted()
    }

    mutating func toggleCountry(_ code: String) {
        geoCodes = Set(geoCodes).symmetricDifference([code.uppercased()]).sorted()
    }

    func generatedTitle(appGroups: [AppGroup], now: Date = Date()) -> String {
        guard case .success(let r) = build(now: now) else { return "" }
        return r.title(appGroups: appGroups)
    }

    var lifetimePhrase: String? {
        guard case .duration(let remember) = lifetime else { return nil }
        return "for \(remember.title.lowercased())"
    }

    var codeHash: (String) -> String? = AppIdentityResolver.codeHash(executablePath:)
    private let hashMemo = HashMemo()

    private final class HashMemo {
        var path: String?
        var hash: String?
    }

    private func pathHash(_ path: String) -> String? {
        if hashMemo.path != path { hashMemo.path = path; hashMemo.hash = codeHash(path) }
        return hashMemo.hash
    }

    func build(now: Date = Date()) -> Result<Rule, DraftErrors> {
        var errors: [String] = []

        let app: AppMatcher
        switch appKind {
        case .any: app = .any
        case .app:
            if var ref = appRef {
                ref.identifyBy = ref.bundleID == nil ? .path : identifyBy
                if ref.identifyBy == .path && ref.path == nil { errors.append("This application has no known file path, so it can’t be identified by path.") }
                if ref.identifyBy == .path, let path = ref.path, VersionedPath.isPattern(path), !anyVersion {
                    errors.append("Choose the application again to match one version.")
                }
                if ref.identifyBy == .path, anyVersion, let path = ref.path {
                    ref.path = VersionedPath.pattern(for: path) ?? path
                    if ref.teamID == nil, action == .allow || (scheduleID != nil && scheduledAction == .allow) {
                        errors.append("Any version cannot allow a program without a developer signature. Use it to deny or ask.")
                    }
                    ref.pinnedHash = nil
                } else if ref.identifyBy == .path, !allowUpdatesAtPath, let path = ref.path {
                    ref.pinnedHash = ref.pinnedHash ?? pathHash(path)
                } else {
                    ref.pinnedHash = nil
                }
                app = .app(ref)
            } else { errors.append("Choose an application."); app = .any }
        case .group:
            if let id = appGroupID { app = .group(id) } else { errors.append("Choose an application group."); app = .any }
        case .tag:
            let tag = AppGroup.normalizedTag(appTag)
            if tag.isEmpty { errors.append("Choose a tag."); app = .any } else { app = .tag(tag) }
        case .appleServices: app = .appleServices
        case .developer:
            if let developer { app = .developer(developer) } else { errors.append("Choose an application signed by the developer."); app = .any }
        }

        let server: ServerMatcher
        let text = serverText.trimmingCharacters(in: .whitespacesAndNewlines)
        switch serverKind {
        case .any: server = .any
        case .network: server = .network(networkScope)
        case .unsupported: server = keptServer ?? .any
        case .group:
            if let hostGroupID { server = .group(hostGroupID) } else { errors.append("Choose an object."); server = .any }
        case .domain, .host:
            let isDomain = serverKind == .domain
            var value = DomainName.normalize(text)
            if isDomain, value.hasPrefix("*.") { value.removeFirst(2) }
            if value.isEmpty {
                errors.append(isDomain ? "Enter a domain, for example slack.com." : "Enter a host name, for example wss-primary.slack.com.")
                server = .any
            } else if IPAddress(value) != nil || CIDR(value) != nil {
                errors.append("“\(value)” is an IP address. Use “IP / Range” for addresses.")
                server = .any
            } else if !DomainName.isValid(value) {
                errors.append("“\(value)” is not a valid \(isDomain ? "domain" : "host name"). Use letters, digits, hyphens and dots.")
                server = .any
            } else {
                server = isDomain ? .domain(value) : .host(value)
            }
        case .regex:
            if text.isEmpty { errors.append("Enter a regular expression, for example .*\\.example\\.com."); server = .any }
            else if !HostRegex.isValid(text) {
                errors.append("“\(text)” is not a valid regular expression (at most \(HostRegex.maxPatternLength) characters).")
                server = .any
            } else { server = .regex(text) }
        case .address:
            if text.isEmpty { errors.append("Enter an IP address or a range such as 10.0.0.0/8."); server = .any }
            else if let cidr = CIDR(text) { server = .cidr(cidr) }
            else { errors.append("“\(text)” is not an IPv4 or IPv6 address or range (for example 203.0.113.0/24)."); server = .any }
        }

        let port: PortMatcher
        switch portKind {
        case .any: port = .any
        case .single:
            if let p = Self.parsePort(portText) { port = .single(p) } else { errors.append("Enter a port from 1 to 65535."); port = .any }
        case .range:
            if let a = Self.parsePort(portText), let b = Self.parsePort(portEndText) { port = .range(a, b) }
            else { errors.append("Enter both ends of the port range, each from 1 to 65535."); port = .any }
        case .group:
            if let id = portGroupID { port = .group(id) } else { errors.append("Choose a port group."); port = .any }
        }

        let interface: InterfaceMatcher
        switch interfaceKind {
        case .any: interface = .any
        case .kind: interface = .kind(interfaceType)
        case .named:
            let n = interfaceName.trimmingCharacters(in: .whitespacesAndNewlines)
            if n.isEmpty { errors.append("Enter an interface name, for example en0."); interface = .any } else { interface = .named(n) }
        }

        let geo: GeoMatcher
        switch geoKind {
        case .any: geo = .any
        case .countries, .except:
            if geoCodes.isEmpty {
                errors.append(geoKind == .countries ? "Choose at least one country." : "Choose at least one country to exclude.")
                geo = .any
            } else {
                geo = geoKind == .countries ? .countries(geoCodes) : .except(geoCodes)
            }
        }

        let life: RuleLifetime
        switch lifetime {
        case .forever: life = .forever
        case .untilQuit:
            life = .untilQuit
            if appKind != .app { errors.append("“Until Quit” needs a specific application.") }
        case .untilRestart: life = .untilRestart
        case .untilLogout: life = .untilLogout
        case .duration(let remember): life = .until(now.addingTimeInterval(remember.duration ?? 0))
        case .until:
            life = .until(untilDate)
            if untilDate <= now { errors.append("The expiry date must be in the future.") }
        }

        if appKind == .app, let script, !script.canBeAllowed, action == .allow || scheduledAction == .allow {
            errors.append("The script cannot be read, so it cannot be allowed.")
        }

        if action == .pass, extras.isEmpty { errors.append("Choose what the rule does besides continuing.") }
        let route = buildRoute(&errors)
        let fallback = buildFallback(route: route, &errors)

        guard errors.isEmpty else { return .failure(DraftErrors(messages: errors)) }

        var rule = base
        rule.action = action
        rule.condition = RuleCondition(app: app, server: server, port: port, transport: transport, direction: direction, interface: interface, geo: geo, via: viaRef)
        rule.condition.owner = owner
        rule.condition.whileInterface = whileInterface
        rule.condition.script = appKind == .app ? script : nil
        rule.condition.verifiedOnly = verifiedOnly && appKind != .app
        rule.lifetime = life
        rule.scheduleID = scheduleID
        rule.scheduledAction = scheduleID != nil && action != .pass ? scheduledAction : nil
        rule.machineID = machineID
        rule.blocksUnlessAllowed = blocksUnlessAllowed && (action == .ask || rule.scheduledAction == .ask) ? true : nil
        rule.coversHelpers = coversHelpers && (appKind == .app || appKind == .group || appKind == .tag) ? true : nil
        rule.vpn = vpn == .exempt && action != .allow && rule.scheduledAction != .allow ? nil : vpn
        if let codes = exitCountries, action != .deny {
            if codes.isEmpty { errors.append("Choose at least one country the exit address may be in.") }
            else { rule.exitCountry = ExitCountryRule(countries: codes, whenUnknown: exitUnknown) }
        } else {
            rule.exitCountry = nil
        }
        let allows = action == .allow || rule.scheduledAction == .allow
        rule.routeVia = allows ? route : nil
        rule.routeIfUnavailable = allows && route != nil && routeIfUnavailable == .block ? .block : nil
        rule.serviceClass = allows ? serviceClass : nil
        rule.routeFallback = allows ? fallback : nil
        rule.groupID = groupID
        rule.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        rule.notes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        rule.isEnabled = isEnabled
        rule.isPriority = isPriority
        rule.extras = extras.isEmpty ? nil : extras
        return .success(rule)
    }

    private func buildRoute(_ errors: inout [String]) -> RouteTarget? {
        let target: RouteTarget?
        switch routeKind {
        case .none: return nil
        case .unsupported: return keptRoute
        case .interface: target = .interface(name: routeInterface.trimmingCharacters(in: .whitespaces))
        case .network:
            guard let routeProfileID else { errors.append("Choose the profile whose network the route goes to."); return nil }
            target = .profileNetwork(profileID: routeProfileID)
        case .socks5, .httpConnect:
            let host = proxyHost.trimmingCharacters(in: .whitespaces)
            guard let port = Self.parsePort(proxyPort) else { errors.append("The proxy needs a port from 1 to 65535."); return nil }
            target = routeKind == .socks5 ? .socks5(host: host, port: port) : .httpConnect(host: host, port: port)
        }
        if let problem = target?.problem {
            errors.append(problem.prefix(1).uppercased() + problem.dropFirst() + ".")
            return nil
        }
        return target
    }

    private func buildFallback(route: RouteTarget?, _ errors: inout [String]) -> RouteFallback? {
        guard fallbackOn, routeKind == .interface, case .interface(let primary)? = route else { return nil }
        func number(_ text: String, _ what: String) -> Int?? {
            let t = text.trimmingCharacters(in: .whitespaces)
            if t.isEmpty { return .some(nil) }
            guard let v = Int(t) else { errors.append("The \(what) must be a whole number."); return nil }
            return .some(v)
        }
        guard let latency = number(fallbackLatency, "latency limit"), let loss = number(fallbackLoss, "loss limit") else { return nil }
        let fallback = RouteFallback(interface: fallbackInterface.trimmingCharacters(in: .whitespaces), maxLatencyMilliseconds: latency, maxLossPercent: loss)
        if fallback.interface == primary { errors.append("The fallback must be another interface than the route."); return nil }
        if let problem = fallback.problem {
            errors.append("Link quality switch: " + problem + ".")
            return nil
        }
        return fallback
    }

    static func parsePort(_ text: String) -> UInt16? {
        let t = text.trimmingCharacters(in: .whitespaces)
        guard let v = UInt16(t), v >= 1 else { return nil }
        return v
    }
}

struct DraftErrors: Error, Equatable {
    var messages: [String]
}
