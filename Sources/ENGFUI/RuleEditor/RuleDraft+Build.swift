import ENGFCore
import Foundation

struct DraftErrors: Error, Equatable {
    let messages: [String]
}

extension RuleDraft {
    func build(now: Date = Date()) -> Result<Rule, DraftErrors> {
        var errors: [String] = []
        let app = builtApp(&errors)
        let server = builtServer(&errors)
        let port = builtPort(&errors)
        let interface = builtInterface(&errors)
        let geo = builtGeo(&errors)
        let life = builtLifetime(now: now, &errors)
        if appKind == .app, let script, !script.canBeAllowed, action == .allow || scheduledAction == .allow {
            errors.append("The script cannot be read, so it cannot be allowed.")
        }

        if action == .pass, extras.isEmpty { errors.append("Choose what the rule does besides continuing.") }
        let exitCountry = builtExitCountry(&errors)
        let route = buildRoute(&errors)
        let fallback = buildFallback(route: route, &errors)
        if !errors.isEmpty { return .failure(DraftErrors(messages: errors)) }

        var rule = base
        rule.action = action
        rule.isEnabled = isEnabled
        rule.isPriority = isPriority
        rule.condition = RuleCondition(app: app, server: server, port: port, transport: transport, direction: direction, interface: interface, geo: geo, via: viaRef)
        rule.condition.viaAnyDepth = viaRef != nil && viaAnyDepth ? true : nil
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
        rule.exitCountry = exitCountry
        let allows = action == .allow || rule.scheduledAction == .allow
        rule.routeVia = allows ? route : nil
        rule.routeIfUnavailable = allows && route != nil && routeIfUnavailable == .block ? .block : nil
        rule.serviceClass = allows ? serviceClass : nil
        rule.routeFallback = allows ? fallback : nil
        rule.groupID = groupID
        rule.name = Self.trimmed(name)
        rule.notes = Self.trimmed(notes)
        rule.extras = extras.isEmpty ? nil : extras
        return .success(rule)
    }

    static func parsePort(_ text: String) -> UInt16? {
        guard let number = UInt16(text.trimmingCharacters(in: .whitespaces)), number > 0 else { return nil }
        return number
    }

    private static func trimmed(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func builtExitCountry(_ errors: inout [String]) -> ExitCountryRule? {
        guard let codes = exitCountries, action != .deny else { return nil }
        if codes.isEmpty {
            errors.append("Choose at least one country the exit address may be in.")
            return nil
        }
        return ExitCountryRule(countries: codes, whenUnknown: exitUnknown)
    }

    private func builtApp(_ errors: inout [String]) -> AppMatcher {
        switch appKind {
        case .any: return .any
        case .appleServices: return .appleServices
        case .app:
            guard let ref = appRef else { errors.append("Choose an application."); return .any }
            return .app(chosenApp(ref, &errors))
        case .group:
            guard let appGroupID else { errors.append("Choose an application group."); return .any }
            return .group(appGroupID)
        case .tag:
            let tag = AppGroup.normalizedTag(appTag)
            if tag.isEmpty { errors.append("Choose a tag."); return .any }
            return .tag(tag)
        case .developer:
            if let developer { return .developer(developer) }
            errors.append("Choose an application signed by the developer.")
            return .any
        }
    }

    private func chosenApp(_ chosen: AppRef, _ errors: inout [String]) -> AppRef {
        var ref = chosen
        ref.identifyBy = ref.bundleID == nil ? .path : identifyBy
        let byPath = ref.identifyBy == .path
        if byPath, ref.path == nil { errors.append("This application has no known file path, so it can’t be identified by path.") }
        if ref.identifyBy == .path, let path = ref.path, VersionedPath.isPattern(path), !anyVersion {
            errors.append("Choose the application again to match one version.")
        }
        if byPath, anyVersion, let path = ref.path {
            ref.path = VersionedPath.pattern(for: path) ?? path
            if ref.teamID == nil, action == .allow || (scheduleID != nil && scheduledAction == .allow) {
                errors.append("Any version cannot allow a program without a developer signature. Use it to deny or ask.")
            }
        }
        let pins = byPath && !anyVersion && !allowUpdatesAtPath
        ref.pinnedHash = pins ? ref.path.flatMap { ref.pinnedHash ?? pathHash($0) } : nil
        return ref
    }

    private func builtServer(_ errors: inout [String]) -> ServerMatcher {
        let text = Self.trimmed(serverText)
        switch serverKind {
        case .any: return .any
        case .network: return .network(networkScope)
        case .unsupported: return keptServer ?? .any
        case .group:
            if let hostGroupID { return .group(hostGroupID) }
            errors.append("Choose an object.")
            return .any
        case .domain, .host:
            return hostName(text, isDomain: serverKind == .domain, &errors) ?? .any
        case .regex:
            if text.isEmpty { errors.append("Enter a regular expression, for example .*\\.example\\.com."); return .any }
            guard HostRegex.isValid(text) else {
                errors.append("“\(text)” is not a valid regular expression (at most \(HostRegex.maxPatternLength) characters).")
                return .any
            }
            return .regex(text)
        case .address:
            if text.isEmpty { errors.append("Enter an IP address or a range such as 10.0.0.0/8."); return .any }
            if let range = CIDR(text) { return .cidr(range) }
            errors.append("“\(text)” is not an IPv4 or IPv6 address or range (for example 203.0.113.0/24).")
            return .any
        }
    }

    private func hostName(_ text: String, isDomain: Bool, _ errors: inout [String]) -> ServerMatcher? {
        var value = DomainName.normalize(text)
        if isDomain, value.hasPrefix("*.") { value.removeFirst(2) }
        let problem: String? = if value.isEmpty {
            isDomain ? "Enter a domain, for example slack.com." : "Enter a host name, for example wss-primary.slack.com."
        } else if IPAddress(value) != nil || CIDR(value) != nil {
            "“\(value)” is an IP address. Use “IP / Range” for addresses."
        } else if !DomainName.isValid(value) {
            "“\(value)” is not a valid \(isDomain ? "domain" : "host name"). Use letters, digits, hyphens and dots."
        } else {
            nil
        }
        if let problem {
            errors.append(problem)
            return nil
        }
        return isDomain ? .domain(value) : .host(value)
    }

    private func builtPort(_ errors: inout [String]) -> PortMatcher {
        switch portKind {
        case .any:
            return .any
        case .single:
            if let number = Self.parsePort(portText) { return .single(number) }
            errors.append("Enter a port from 1 to 65535.")
        case .range:
            if let low = Self.parsePort(portText), let high = Self.parsePort(portEndText) { return .range(low, high) }
            errors.append("Enter both ends of the port range, each from 1 to 65535.")
        case .group:
            if let portGroupID { return .group(portGroupID) }
            errors.append("Choose a port group.")
        }
        return .any
    }

    private func builtInterface(_ errors: inout [String]) -> InterfaceMatcher {
        switch interfaceKind {
        case .any: return .any
        case .kind: return .kind(interfaceType)
        case .named:
            let name = Self.trimmed(interfaceName)
            guard name.isEmpty else { return .named(name) }
            errors.append("Enter an interface name, for example en0.")
            return .any
        }
    }

    private func builtGeo(_ errors: inout [String]) -> GeoMatcher {
        switch geoKind {
        case .any:
            return .any
        case .countries, .except:
            if geoCodes.isEmpty {
                errors.append(geoKind == .countries ? "Choose at least one country." : "Choose at least one country to exclude.")
                return .any
            }
            return geoKind == .countries ? .countries(geoCodes) : .except(geoCodes)
        }
    }

    private func builtLifetime(now: Date, _ errors: inout [String]) -> RuleLifetime {
        switch lifetime {
        case .forever: return .forever
        case .untilRestart: return .untilRestart
        case .untilLogout: return .untilLogout
        case .duration(let remember): return .until(now.addingTimeInterval(remember.duration ?? 0))
        case .untilQuit:
            if appKind != .app { errors.append("“Until Quit” needs a specific application.") }
            return .untilQuit
        case .until:
            if untilDate <= now { errors.append("The expiry date must be in the future.") }
            return .until(untilDate)
        }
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
        case .vpn:
            target = .vpn(serviceID: routeVPNService)
        case .socks5, .httpConnect:
            let host = proxyHost.trimmingCharacters(in: .whitespaces)
            guard let port = Self.parsePort(proxyPort) else { errors.append("The proxy needs a port from 1 to 65535."); return nil }
            target = routeKind == .socks5 ? .socks5(host: host, port: port) : .httpConnect(host: host, port: port)
        case .server:
            let port = Self.parsePort(serverPort)
            guard port != nil || serverPort.trimmingCharacters(in: .whitespaces).isEmpty else {
                errors.append("The server's port must be from 1 to 65535, or empty for the same port."); return nil
            }
            target = .endpoint(host: serverHost.trimmingCharacters(in: .whitespaces), port: port)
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
}
