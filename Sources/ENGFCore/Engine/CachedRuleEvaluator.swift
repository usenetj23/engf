import Foundation
import Synchronization

extension RuleEngine.Configuration {
    public var fingerprint: Int {
        var hasher = Hasher()
        for rule in rules { hasher.combine(Self.withoutUsage(rule)) }
        hasher.combine(groups); hasher.combine(appGroups); hasher.combine(profile); hasher.combine(mode); hasher.combine(filterEnabled)
        hasher.combine(allowIncomingFromLocalNetwork); hasher.combine(pause); hasher.combine(lockdown); hasher.combine(monitorOnly); hasher.combine(alertTimeout); hasher.combine(allowUnanswered); hasher.combine(readServerNames)
        hasher.combine(blocklistsFollowAliases); hasher.combine(deniesWithoutApp); hasher.combine(countsUnknownCountries)
        hasher.combine(unknownNetworkProfile); hasher.combine(profileNetwork); hasher.combine(newServerWatches)
        hasher.combine(routeViaVPN); hasher.combine(routeNetworks)
        hasher.combine(helpersAnyProgram); hasher.combine(vpnKillSwitch); hasher.combine(noVPNProfile); hasher.combine(localRanges); hasher.combine(activeInterfaceKinds)
        hasher.combine(routingEnabled); hasher.combine(linkFallbacks); hasher.combine(callMode); hasher.combine(callModeApps)
        hasher.combine(dataLimited); hasher.combine(dataLimitUntil); hasher.combine(speedLimits); hasher.combine(exitCountries); hasher.combine(exitReadAt)
        hasher.combine(order); hasher.combine(hostGroups); hasher.combine(portGroups); hasher.combine(schedules); hasher.combine(listSchedules); hasher.combine(listGroupSchedules)
        for list in blocklists {
            hasher.combine(list.id); hasher.combine(list.isEnabled); hasher.combine(list.scope); hasher.combine(list.reportsOnly)
            hasher.combine(list.name); hasher.combine(list.updatedAt); hasher.combine(list.entries.count)
        }
        return hasher.finalize()
    }

    private static func withoutUsage(_ rule: Rule) -> Rule {
        var plain = rule
        plain.matchCount = 0
        plain.lastMatchedAt = nil
        return plain
    }
}

public final class CachedRuleEvaluator: RuleEvaluating, Sendable {
    private struct Built: Sendable {
        let fingerprint: Int
        let engine: RuleEngine
    }

    private let latest = Mutex<Built?>(nil)
    private let countryLookup: (@Sendable (String) -> String?)?

    public init(countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.countryLookup = countryLookup
    }

    public func engine(for configuration: FilterConfiguration) -> RuleEngine {
        let wanted = configuration.fingerprint
        let kept = latest.withLock { $0 }
        if let kept, kept.fingerprint == wanted { return kept.engine }
        let fresh = build(configuration, from: kept)
        latest.withLock { $0 = Built(fingerprint: wanted, engine: fresh) }
        return fresh
    }

    public func engine(previewing configuration: FilterConfiguration) -> RuleEngine {
        build(configuration, from: latest.withLock { $0 })
    }

    private func build(_ configuration: FilterConfiguration, from kept: Built?) -> RuleEngine {
        RuleEngine(configuration, reusing: kept?.engine, countryLookup: countryLookup)
    }

    public func evaluate(_ flow: FlowDescriptor, configuration: FilterConfiguration, now: Date) -> Verdict {
        engine(for: configuration).evaluate(flow, now: now)
    }

    public func evaluate(_ flows: [FlowDescriptor], configuration: FilterConfiguration, now: Date) -> [Verdict] {
        let engine = engine(for: configuration)
        let parts = (flows.count + Self.sharedOut - 1) / Self.sharedOut
        guard parts > 1 else { return flows.map { engine.evaluate($0, now: now) } }
        let found = Mutex([[Verdict]](repeating: [], count: parts))
        DispatchQueue.concurrentPerform(iterations: parts) { part in
            let start = part * Self.sharedOut
            let verdicts = flows[start..<min(start + Self.sharedOut, flows.count)].map { engine.evaluate($0, now: now) }
            found.withLock { $0[part] = verdicts }
        }
        return found.withLock { Array($0.joined()) }
    }

    private static let sharedOut = 512
}
