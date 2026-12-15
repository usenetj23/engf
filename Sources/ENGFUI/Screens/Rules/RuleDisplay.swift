import SwiftUI
import ENGFCore


extension RuleAction {
    var symbolName: String {
        switch self {
        case .allow: "checkmark.circle.fill"
        case .deny: "minus.circle.fill"
        case .ask: "questionmark.circle.fill"
        case .pass: "arrow.down.circle.fill"
        }
    }
    var tint: Color {
        switch self {
        case .allow: Theme.allowed
        case .deny: Theme.denied
        case .ask: Theme.attention
        case .pass: Color.secondary
        }
    }
}

struct RuleActionIcon: View {
    let action: RuleAction
    var size: CGFloat = 15
    var body: some View {
        Image(systemName: action.symbolName)
            .font(.system(size: size))
            .foregroundStyle(action.tint)
            .accessibilityLabel(action.title)
            .help(action.title)
    }
}

extension NetworkInterface.Kind {
    static let allKinds: [NetworkInterface.Kind] = [.wifi, .ethernet, .vpn, .loopback, .other]
    var displayTitle: String {
        switch self {
        case .wifi: "Wi-Fi"
        case .ethernet: "Ethernet"
        case .vpn: "VPN"
        case .loopback: "Loopback"
        case .other: "Other"
        }
    }
}

extension InterfaceMatcher {
    var displayTitle: String {
        switch self {
        case .any: "Any interface"
        case .kind(let k): k.displayTitle
        case .named(let n): n
        }
    }
}

extension DirectionMatcher {
    var symbolName: String {
        switch self {
        case .outgoing: "arrow.up.right"
        case .incoming: "arrow.down.left"
        case .both: "arrow.up.arrow.down"
        }
    }
    var accessibilityTitle: String {
        switch self {
        case .outgoing: "Outgoing"
        case .incoming: "Incoming"
        case .both: "Both directions"
        }
    }
}

extension RuleSuggestionKind {
    var tone: TagLabel.Tone {
        switch self { case .redundant: .neutral; case .unreachable: .warning; case .appMissing: .danger; case .unused: .warning; case .programChanged: .warning
        case .noIdentityCheck: .warning; case .idlePriority: .neutral }
    }
    var pluralSummary: String {
        switch self {
        case .redundant: "redundant"; case .unreachable: "never reached"; case .appMissing: "for an app that is no longer installed"; case .unused: "unused"
        case .programChanged: "for a program that changed since the rule was made"
        case .noIdentityCheck: "allowing any program at a path"
        case .idlePriority: "with a priority that changes nothing"
        }
    }
}

enum RuleText {
    static func appName(_ matcher: AppMatcher, appGroups: [AppGroup]) -> String {
        switch matcher {
        case .any: "Any app"
        case .app(let ref): AppDisplayName.resolve(ref)
        case .group(let id): (appGroups.first { $0.id == id }?.name).map { "\($0) (group)" } ?? "Missing app group"
        case .tag(let tag): "Tag \(tag)"
        case .appleServices: "Apple Services"
        case .developer(let d): "\(d.name) (developer)"
        }
    }

    static func port(_ c: RuleCondition) -> String {
        c.transport == .any ? c.port.title : "\(c.port.title) \(c.transport.title)"
    }

    static func identity(_ matcher: AppMatcher, appGroups: [AppGroup]) -> String {
        switch matcher {
        case .any: return "Applies to every application"
        case .group(let id):
            guard let g = appGroups.first(where: { $0.id == id }) else { return "The application group no longer exists" }
            return "\(g.members.count) \(g.members.count == 1 ? "app" : "apps") in this group"
        case .tag(let tag):
            let named = appGroups.filter { $0.tags.contains(tag) }
            return named.isEmpty ? "No application group has this tag"
                : "Every program in \(named.count) \(named.count == 1 ? "group" : "groups"): \(named.map(\.name).joined(separator: ", "))"
        case .developer(let d):
            return "Every program signed by team \(d.teamID)"
        case .appleServices:
            return "Background services that are part of macOS, verified by Apple’s code signature. Apps you open, web content and command line tools are not included."
        case .app(let ref):
            switch ref.identifyBy {
            case .signature: return ref.bundleID.map { "Matched by code signature (\($0))" } ?? "Matched by code signature"
            case .path: return ref.path.map { "Matched by path (\($0))" } ?? "Matched by path"
            }
        }
    }
}

enum RuleSentence {
    static func countrySuffix(_ geo: GeoMatcher) -> String {
        guard geo != .any else { return "" }
        let countries = geo.codes.map { CountryCatalog.name(of: $0) }.formatted(.list(type: .or).locale(Locale(identifier: "en_US")))
        return geo.isExclusion ? " outside \(countries)" : " in \(countries)"
    }

    static func make(_ rule: Rule, appGroups: [AppGroup], lifetimePhrase: String? = nil, routeText: ((RouteTarget) -> String)? = nil) -> String {
        let c = rule.condition
        let subject: String
        switch c.app {
        case .any: subject = "any app"
        case .app(let ref): subject = AppDisplayName.resolve(ref)
        case .group(let id): subject = (appGroups.first { $0.id == id }?.name).map { "apps in the “\($0)” group" } ?? "an app group that no longer exists"
        case .tag(let tag): subject = "apps in groups tagged “\(tag)”"
        case .appleServices: subject = "macOS background services"
        case .developer(let d): subject = "every app by \(d.name)"
        }
        let verb: String
        switch c.direction {
        case .outgoing: verb = "to connect to"
        case .incoming: verb = "to accept connections from"
        case .both: verb = "to exchange connections with"
        }
        let starter = (c.verifiedOnly ? " from verified developers" : "") + (c.owner.map { " \($0.phrase)" } ?? "")
            + (c.script.map { " running \($0.name)" } ?? "")
            + (c.via.map { " started by \(AppDisplayName.resolve($0))" } ?? "")
        let server: String
        switch c.server {
        case .any, .host, .domain, .group, .network, .regex, .unsupported: server = c.server.phrase
        case .cidr(let r): server = r.isSingleAddress ? r.description : "any address in \(r.description)"
        }
        var s: String
        switch rule.action {
        case .allow: s = "Allow \(subject)\(starter) \(verb) \(server)"
        case .deny: s = "Deny \(subject)\(starter) \(verb) \(server)"
        case .ask: s = "Ask me when \(subject)\(starter) wants \(verb) \(server)"
        case .pass: s = "Note when \(subject)\(starter) wants \(verb) \(server)"
        }
        s += countrySuffix(c.geo)
        switch (c.port, c.transport) {
        case (.any, .any): break
        case (.any, let t): s += " over \(t.title)"
        case (.single(let p), .any): s += " on port \(p)"
        case (.single(let p), let t): s += " on port \(p) (\(t.title))"
        case (.range(let a, let b), .any): s += " on ports \(a) to \(b)"
        case (.range(let a, let b), let t): s += " on ports \(a) to \(b) (\(t.title))"
        case (.group, .any): s += " on a port group"
        case (.group, let t): s += " on a port group (\(t.title))"
        }
        if c.interface != .any { s += " via \(c.interface.displayTitle)" }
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
        return s + ", " + (lifetimePhrase ?? lifetime(rule.lifetime, app: c.app)) + "."
    }

    static func lifetime(_ l: RuleLifetime, app: AppMatcher) -> String {
        switch l {
        case .forever: return "from now on"
        case .untilQuit:
            if case .app(let ref) = app { return "until \(AppDisplayName.resolve(ref)) quits" }
            return "until the app quits"
        case .untilRestart: return "until the next restart"
        case .untilLogout: return "until you log out"
        case .until(let d): return "until " + d.formatted(date: .abbreviated, time: .shortened)
        }
    }
}
