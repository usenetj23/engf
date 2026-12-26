import ENGFCore
import Foundation

struct RuleDraft {
    enum AppKind: Hashable { case any, app, group, tag, developer, appleServices }
    enum ServerKind: Hashable { case any, domain, host, address, regex, group, network, unsupported }
    enum PortKind: Hashable { case any, single, range, group }
    enum InterfaceKind: Hashable { case any, kind, named }
    enum GeoKind: Hashable { case any, countries, except }
    enum RouteKind: Hashable { case none, interface, network, vpn, socks5, httpConnect, server, unsupported }
    enum LifetimeChoice: Hashable {
        case forever, untilQuit, untilRestart, untilLogout, until
        case duration(AlertDecision.Remember)
    }

    var base: Rule
    var action: RuleAction
    var isEnabled: Bool
    var isPriority: Bool

    var appKind: AppKind
    var appRef: AppRef?
    var identifyBy: IdentifyBy
    var appGroupID: UUID?
    var appTag = ""
    var developer: DeveloperRef?
    var viaRef: AppRef?
    var viaAnyDepth = false
    var script: ScriptRef?
    var owner: ProcessOwner?
    var whileInterface: InterfaceActivity?
    var verifiedOnly = false
    var allowUpdatesAtPath: Bool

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
    var routeVPNService: String?
    var proxyHost = ""
    var proxyPort = ""
    var serverHost = ""
    var serverPort = ""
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

    init(rule: Rule, now: Date = Date()) {
        base = rule
        action = rule.action
        isEnabled = rule.isEnabled
        isPriority = rule.isPriority
        let c = rule.condition
        viaRef = c.via
        viaAnyDepth = c.viaAnyDepth == true
        script = c.script
        owner = c.owner
        whileInterface = c.whileInterface
        verifiedOnly = c.verifiedOnly
        appKind = Self.kind(of: c.app)
        appRef = if case .app(let ref) = c.app { ref } else { nil }
        appGroupID = if case .group(let id) = c.app { id } else { nil }
        identifyBy = appRef?.identifyBy ?? .signature
        if case .tag(let tag) = c.app { appTag = tag }
        if case .developer(let d) = c.app { developer = d }
        direction = c.direction
        (serverKind, serverText) = Self.serverChoice(c.server)
        if case .group(let id) = c.server { hostGroupID = id }
        if case .network(let scope) = c.server { networkScope = scope }
        if case .unsupported = c.server { keptServer = c.server }
        (portKind, portText, portEndText) = Self.portChoice(c.port)
        if case .group(let id) = c.port { portGroupID = id }
        transport = c.transport
        (interfaceKind, interfaceType, interfaceName) = Self.interfaceChoice(c.interface)
        switch c.geo {
        case .any: geoKind = .any; geoCodes = []
        case .countries(let codes): geoKind = .countries; geoCodes = Set(codes.map { $0.uppercased() }).sorted()
        case .except(let codes): geoKind = .except; geoCodes = Set(codes.map { $0.uppercased() }).sorted()
        }
        (lifetime, untilDate) = Self.lifetimeChoice(rule.lifetime, now: now)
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
        case .vpn(let id)?: routeKind = .vpn; routeVPNService = id
        case .endpoint(let host, let port)?: routeKind = .server; serverHost = host; serverPort = port.map(String.init) ?? ""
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
        extras = rule.extras ?? RuleExtras()
        if case .app(let ref) = c.app, ref.identifyBy == .path {
            anyVersion = ref.path.map(VersionedPath.isPattern) == true
            allowUpdatesAtPath = ref.pinnedHash == nil
        } else {
            allowUpdatesAtPath = false
        }
    }

    private static func kind(of app: AppMatcher) -> AppKind {
        switch app {
        case .any: .any
        case .app: .app
        case .group: .group
        case .tag: .tag
        case .developer: .developer
        case .appleServices: .appleServices
        }
    }

    private static func serverChoice(_ server: ServerMatcher) -> (ServerKind, String) {
        switch server {
        case .any: (.any, "")
        case .domain(let name): (.domain, name)
        case .host(let name): (.host, name)
        case .cidr(let range): (.address, range.description)
        case .regex(let pattern): (.regex, pattern)
        case .group: (.group, "")
        case .network: (.network, "")
        case .unsupported: (.unsupported, "")
        }
    }

    private static func portChoice(_ port: PortMatcher) -> (PortKind, String, String) {
        switch port {
        case .any: (.any, "", "")
        case .single(let number): (.single, String(number), "")
        case .range(let low, let high): (.range, String(low), String(high))
        case .group: (.group, "", "")
        }
    }

    private static func interfaceChoice(_ interface: InterfaceMatcher) -> (InterfaceKind, NetworkInterface.Kind, String) {
        switch interface {
        case .any: (.any, .wifi, "")
        case .kind(let kind): (.kind, kind, "")
        case .named(let name): (.named, .wifi, name)
        }
    }

    private static func lifetimeChoice(_ lifetime: RuleLifetime, now: Date) -> (LifetimeChoice, Date) {
        let tomorrow = now.addingTimeInterval(86_400)
        return switch lifetime {
        case .forever: (.forever, tomorrow)
        case .untilQuit: (.untilQuit, tomorrow)
        case .untilRestart: (.untilRestart, tomorrow)
        case .untilLogout: (.untilLogout, tomorrow)
        case .until(let end): (.until, end)
        }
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
        (try? build(now: now).get())?.title(appGroups: appGroups) ?? ""
    }

    var lifetimePhrase: String? {
        guard case .duration(let remember) = lifetime else { return nil }
        return "for \(remember.title.lowercased())"
    }

    var codeHash: (String) -> String? = AppIdentityResolver.codeHash(executablePath:)
    private let hashCache = PathHashCache()

    private final class PathHashCache {
        var last: (path: String, hash: String?)?
    }

    func pathHash(_ path: String) -> String? {
        if let last = hashCache.last, last.path == path { return last.hash }
        let hash = codeHash(path)
        hashCache.last = (path, hash)
        return hash
    }
}
