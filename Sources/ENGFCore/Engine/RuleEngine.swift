import Foundation
import os

public struct RuleEngine: Sendable {
    public let configuration: Configuration
    let core: RuleCore?

    public init(_ configuration: Configuration, reusing previous: RuleEngine? = nil, countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.init(configuration, core: withExtendedLifetime(previous) { RuleCore(configuration, countryLookup: countryLookup) })
    }

    init(_ configuration: Configuration, core: RuleCore?, isStrict: Bool = false) {
        self.core = core
        self.isStrict = isStrict || core == nil
        self.configuration = core?.configuration ?? configuration
        if core == nil { Self.log.fault("The rules were refused by the Rust library: only what the Mac needs goes through") }
    }

    public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                allowIncomingFromLocalNetwork: Bool = true, countryLookup: (@Sendable (String) -> String?)? = nil) {
        var configuration = Configuration(rules: rules, groups: groups, blocklists: blocklists, appGroups: appGroups, profile: profile,
                                          mode: mode, filterEnabled: filterEnabled)
        configuration.allowIncomingFromLocalNetwork = allowIncomingFromLocalNetwork
        self.init(configuration, countryLookup: countryLookup)
    }

    public var isRefused: Bool { core == nil }

    public let isStrict: Bool

    public static func strict(for refused: Configuration, managed: ManagedSettings?, countryLookup: (@Sendable (String) -> String?)? = nil) -> RuleEngine {
        var bare = Configuration(filterEnabled: refused.filterEnabled, pause: refused.pause, lockdown: refused.lockdown, monitorOnly: refused.monitorOnly)
        bare.activeInterfaceKinds = refused.activeInterfaceKinds
        let configuration = ManagedSettings.applying(managed, to: bare)
        return RuleEngine(configuration, core: RuleCore(configuration, countryLookup: countryLookup, isStrict: true), isStrict: true)
    }

    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "rules")

    public func evaluate(_ request: ConnectionRequest, now: Date = Date(), isOpen: Bool = false, pastPause: Bool = false) -> Verdict {
        guard let core else { return RuleCore.strictVerdict(request, configuration, now: now) }
        if let verdict = core.decide(request, now: now, isOpen: isOpen, pastPause: pastPause) { return verdict }
        Self.log.fault("The Rust library gave no answer about a connection")
        return RuleCore.strictVerdict(request, configuration, now: now)
    }

    public func applicableRules(for request: ConnectionRequest, now: Date) -> [Rule] {
        applying(request, now: now).filter { !$0.onlyBinds }.map(\.rule)
    }

    func applying(_ request: ConnectionRequest, now: Date) -> [RuleCore.Applying] { core?.applying(request, now: now) ?? [] }

    public func extraRules(for request: ConnectionRequest, now: Date = Date()) -> [Rule] { core?.withExtras(request, now: now) ?? [] }

    public func bytePatterns(for request: ConnectionRequest, now: Date = Date()) -> [BytePatternObject] { core?.bytePatterns(request, now: now) ?? [] }

    public func speedLimit(for request: ConnectionRequest) -> SpeedLimit? { core?.speedLimit(request) }

    public func requiresAllow(_ verdict: Verdict) -> Bool {
        verdict.matchedRuleID.flatMap { core?.requiresAllow($0) } ?? false
    }

    func isStricter(_ verdict: Verdict, than other: Verdict) -> Bool {
        func degree(_ v: Verdict) -> Int { v.action.strictness * 2 + (v.action == .ask && requiresAllow(v) ? 1 : 0) }
        return degree(verdict) > degree(other)
    }

    public func hasNamedServerRule(for app: AppIdentity, now: Date = Date()) -> Bool { core?.namesServer(for: app, now: now) ?? false }

    public func names(_ matcher: AppMatcher, _ app: AppIdentity, action: RuleAction) -> Bool { core?.names(matcher, app, action: action) ?? false }

    public func denyAllRule(at now: Date) -> Rule? { core?.denyingAll(at: now) }

    public func moved(since: Date, in zone: TimeZone = .current, now: Date) -> Moved { core?.moved(since: since, in: zone, now: now) ?? [.schedules, .timedRule, .pause, .route] }

    public struct Moved: OptionSet, Sendable {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public static let schedules = Moved(rawValue: 1), timedRule = Moved(rawValue: 2), pause = Moved(rawValue: 4), route = Moved(rawValue: 8)
    }

    public func openSchedules(at date: Date) -> Set<UUID> {
        let clock = Schedule.clock(at: date)
        return Set(Dictionary(keepingFirst: configuration.schedules.map { ($0.id, $0) }).values.filter { $0.isActive(at: clock) }.map(\.id))
    }

    public var hasRelayRules: Bool { core?.traits.contains(.relays) == true }
    public var hasKillSwitchRoutes: Bool { core?.traits.contains(.killSwitchRoutes) == true }
    public var hasVPNRouteRules: Bool { core?.traits.contains(.vpnRoutes) == true }
    public var needsResponsibleApp: Bool { core?.traits.contains(.asksStarter) == true }
    public var needsAncestors: Bool { core?.traits.contains(.asksAncestors) == true }

    public static func precedenceOrder(rules: [Rule], blocklists: [Blocklist]) -> [UUID] {
        let (order, lists) = RuleList(rules).precedence()
        let ids = order.map { rules[$0].id }
        return Array(ids[..<lists]) + blocklists.map(\.id) + Array(ids[lists...])
    }
}
