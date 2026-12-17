import Foundation
import Synchronization

extension RuleEngine.Configuration {
    public var fingerprint: Int {
        var h = Hasher()
        for rule in rules {
            h.combine(rule.id); h.combine(rule.name); h.combine(rule.action); h.combine(rule.condition); h.combine(rule.isEnabled)
            h.combine(rule.createdAt); h.combine(rule.lifetime); h.combine(rule.groupID); h.combine(rule.isPriority)
            h.combine(rule.exceptionForBlocklistID); h.combine(rule.isUnapproved); h.combine(rule.scheduleID); h.combine(rule.sectionScheduleID); h.combine(rule.scheduledAction)
            h.combine(rule.routeVia); h.combine(rule.routeIfUnavailable); h.combine(rule.serviceClass); h.combine(rule.routeFallback); h.combine(rule.exitCountry)
            h.combine(rule.vpn); h.combine(rule.coversHelpers); h.combine(rule.blocksUnlessAllowed); h.combine(rule.extras)
        }
        h.combine(groups); h.combine(appGroups); h.combine(profile); h.combine(mode); h.combine(filterEnabled)
        h.combine(allowIncomingFromLocalNetwork); h.combine(pause); h.combine(lockdown); h.combine(monitorOnly); h.combine(alertTimeout); h.combine(allowUnanswered); h.combine(readServerNames)
        h.combine(helpersAnyProgram); h.combine(vpnKillSwitch); h.combine(noVPNProfile); h.combine(localRanges); h.combine(activeInterfaceKinds)
        h.combine(routingEnabled); h.combine(linkFallbacks); h.combine(callMode); h.combine(callModeApps)
        h.combine(dataLimited); h.combine(dataLimitUntil); h.combine(speedLimits); h.combine(exitCountries); h.combine(exitReadAt)
        h.combine(order); h.combine(hostGroups); h.combine(portGroups); h.combine(schedules); h.combine(listSchedules)
        for list in blocklists {
            h.combine(list.id); h.combine(list.name); h.combine(list.isEnabled); h.combine(list.entries.count); h.combine(list.updatedAt)
            h.combine(list.scope); h.combine(list.reportsOnly)
        }
        return h.finalize()
    }
}

public final class CachedRuleEvaluator: RuleEvaluating, @unchecked Sendable {
    private let lock = NSLock()
    private var compiled: (fingerprint: Int, engine: RuleEngine)?
    private let countryLookup: (@Sendable (String) -> String?)?

    public init(countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.countryLookup = countryLookup
    }

    public func engine(for configuration: FilterConfiguration) -> RuleEngine {
        let fingerprint = configuration.fingerprint
        lock.lock()
        let previous = compiled
        lock.unlock()
        if let previous, previous.fingerprint == fingerprint { return previous.engine }
        let engine = RuleEngine(configuration, reusing: previous?.engine, countryLookup: countryLookup)
        lock.lock()
        compiled = (fingerprint, engine)
        lock.unlock()
        return engine
    }

    public func engine(previewing configuration: FilterConfiguration) -> RuleEngine {
        lock.lock()
        let previous = compiled
        lock.unlock()
        return RuleEngine(configuration, reusing: previous?.engine, countryLookup: countryLookup)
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
