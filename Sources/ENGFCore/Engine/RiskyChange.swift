import Foundation

public enum RiskyChange: String, Sendable, Codable, Hashable, CaseIterable, Comparable {
    case lockdown, silentDeny, denyAll, vpnKillSwitch, routeKillSwitch

    public var title: String {
        switch self {
        case .lockdown: tr("Lockdown")
        case .silentDeny: tr("Silent Deny")
        case .denyAll: tr("a Deny rule for every connection")
        case .vpnKillSwitch: tr("blocking outside a VPN")
        case .routeKillSwitch: tr("a route that blocks when its interface is gone")
        }
    }

    public static func titles(_ kinds: Set<RiskyChange>) -> String {
        kinds.sorted().map(\.title).joined(separator: ", ")
    }

    public static func < (lhs: RiskyChange, rhs: RiskyChange) -> Bool {
        allCases.firstIndex(of: lhs)! < allCases.firstIndex(of: rhs)!
    }
}

extension Rule {
    public var riskyKind: RiskyChange? {
        guard isEnabled else { return nil }
        let c = condition
        if action == .deny || scheduledAction == .deny, c.app == .any, c.server == .any, c.direction != .incoming, c.geo == .any || c.geo.isExclusion,
           c.via == nil, c.script == nil, c.owner == nil, exceptionForBlocklistID == nil, vpn == nil, exitCountry == nil {
            return .denyAll
        }
        if asksForRelay, routeVia != nil, routeIfUnavailable == .block { return .routeKillSwitch }
        return nil
    }
}

extension FilterConfiguration {
    var riskyKinds: Set<RiskyChange> {
        var kinds = Set(rules.compactMap(\.riskyKind))
        if lockdown { kinds.insert(.lockdown) }
        if mode == .silentDeny { kinds.insert(.silentDeny) }
        if vpnKillSwitch { kinds.insert(.vpnKillSwitch) }
        return kinds
    }
}

public struct RevertPlan: Sendable, Codable, Hashable {
    public var kinds: Set<RiskyChange> = []
    public var lockdown: Bool?
    public var mode: OperatingMode?
    public var vpnKillSwitch: Bool?
    public var rules: [Rule] = []
    public var disabledRules: [UUID] = []

    public var isEmpty: Bool { kinds.isEmpty }

    public init() {}

    public init(from old: FilterConfiguration, to new: FilterConfiguration, guarding: Set<RiskyChange> = Set(RiskyChange.allCases)) {
        if guarding.contains(.lockdown), new.lockdown, !old.lockdown { kinds.insert(.lockdown); lockdown = false }
        if guarding.contains(.silentDeny), new.mode == .silentDeny, old.mode != .silentDeny, new.profile?.id == old.profile?.id {
            kinds.insert(.silentDeny); mode = old.mode
        }
        if guarding.contains(.vpnKillSwitch), new.vpnKillSwitch, !old.vpnKillSwitch { kinds.insert(.vpnKillSwitch); vpnKillSwitch = false }
        let before = Dictionary(old.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for rule in new.rules {
            guard let kind = rule.riskyKind, guarding.contains(kind) else { continue }
            let earlier = before[rule.id]
            if earlier?.riskyKind == kind { continue }
            kinds.insert(kind)
            if let earlier { rules.append(earlier) } else { disabledRules.append(rule.id) }
        }
    }

    func keeping(_ stays: (RiskyChange, UUID?) -> Bool, of configuration: FilterConfiguration) -> RevertPlan {
        var kept = self
        if !stays(.lockdown, nil) { kept.lockdown = nil }
        if !stays(.silentDeny, nil) { kept.mode = nil }
        if !stays(.vpnKillSwitch, nil) { kept.vpnKillSwitch = nil }
        let ofRules = Dictionary(configuration.rules.map { ($0.id, $0.riskyKind) }, uniquingKeysWith: { first, _ in first })
        func kind(_ id: UUID) -> RiskyChange? { (ofRules[id] ?? nil).flatMap { stays($0, id) ? $0 : nil } }
        kept.rules = rules.filter { kind($0.id) != nil }
        kept.disabledRules = disabledRules.filter { kind($0) != nil }
        let switches = kinds.filter { ![.denyAll, .routeKillSwitch].contains($0) && stays($0, nil) }
        kept.kinds = switches.union(kept.ruleIDs.compactMap(kind))
        return kept
    }

    var ruleIDs: Set<UUID> { Set(rules.map(\.id) + disabledRules) }

    var switches: RevertPlan {
        var switches = RevertPlan()
        switches.putsBack(lockdown: lockdown)
        switches.putsBack(mode: mode)
        return switches
    }

    mutating func putsBack(lockdown earlier: Bool?) {
        lockdown = earlier
        if earlier == nil { kinds.remove(.lockdown) } else { kinds.insert(.lockdown) }
    }

    mutating func putsBack(mode earlier: OperatingMode?) {
        mode = earlier
        if earlier == nil { kinds.remove(.silentDeny) } else { kinds.insert(.silentDeny) }
    }

    public func applied(to configuration: FilterConfiguration) -> FilterConfiguration {
        var result = configuration
        if let lockdown { result.lockdown = lockdown }
        if let mode { result.mode = mode }
        if let vpnKillSwitch { result.vpnKillSwitch = vpnKillSwitch }
        let earlier = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let off = Set(disabledRules)
        for index in result.rules.indices {
            let id = result.rules[index].id
            if let rule = earlier[id] { result.rules[index] = rule } else if off.contains(id) { result.rules[index].isEnabled = false }
        }
        return result
    }
}

public struct RevertWindow: Sendable, Codable, Hashable {
    public var id: UUID
    public var deadline: Date
    public var kinds: Set<RiskyChange>
    public var plan: RevertPlan?

    public static let choices = [30, 60, 120, 300]
    public static let defaultSeconds = 60
    public static let maximumSeconds: TimeInterval = 600

    public init(id: UUID = UUID(), deadline: Date, kinds: Set<RiskyChange>, plan: RevertPlan? = nil) {
        self.id = id; self.deadline = deadline; self.kinds = kinds; self.plan = plan
    }

    func replacing(plan: RevertPlan?) -> RevertWindow? {
        guard let plan, !plan.isEmpty else { return nil }
        return RevertWindow(id: id, deadline: deadline, kinds: plan.kinds, plan: plan)
    }

    public static func bounded(seconds: Int) -> Int {
        choices.last(where: { $0 <= seconds }) ?? choices[0]
    }
}

public struct RevertNotice: Sendable, Codable, Hashable {
    public var id: UUID
    public var kinds: [RiskyChange]
    public var at: Date

    public init(id: UUID, kinds: [RiskyChange], at: Date) {
        self.id = id; self.kinds = kinds; self.at = at
    }
}

public enum RevertGuard {
    public struct Step: Sendable {
        public let configuration: FilterConfiguration
        public let reverted: RevertNotice?
    }

    public static func receive(_ incoming: FilterConfiguration, inForce current: FilterConfiguration, now: Date) -> Step {
        var next = incoming
        guard var window = incoming.revertWindow else { return Step(configuration: next, reverted: nil) }
        window.deadline = min(window.deadline, now.addingTimeInterval(RevertWindow.maximumSeconds))
        let base: FilterConfiguration
        if let open = current.revertWindow, open.id == window.id, let plan = open.plan {
            base = plan.applied(to: current)
        } else {
            base = current
        }
        let plan = RevertPlan(from: base, to: incoming, guarding: window.kinds)
        guard !plan.isEmpty else {
            next.revertWindow = nil
            return Step(configuration: next, reverted: nil)
        }
        window.plan = plan
        next.revertWindow = window
        return expire(next, now: now) ?? Step(configuration: next, reverted: nil)
    }

    public static func expire(_ current: FilterConfiguration, now: Date) -> Step? {
        guard let window = current.revertWindow, window.isOver(at: now) else { return nil }
        var reverted = window.plan?.applied(to: current) ?? current
        reverted.revertWindow = nil
        let kinds = (window.plan?.kinds ?? []).sorted()
        return Step(configuration: reverted, reverted: RevertNotice(id: window.id, kinds: kinds, at: now))
    }
}
