import Foundation

public struct RuleCheck: Sendable, Hashable {
    public enum Kind: String, Sendable, Hashable, CaseIterable {
        case turnedOn, groupOn, inProfile, notExpired, schedule, sectionSchedule, appGroupSchedule
        case application, verifiedDeveloper, owner, script, startedBy, whileInterface
        case server, country, port, transport, direction, interface
        case vpn, exitCountry
        case sectionOn, thisMac
    }

    public var kind: Kind
    public var passed: Bool

    public init(_ kind: Kind, _ passed: Bool) {
        self.kind = kind; self.passed = passed
    }
}

public struct RuleExplanation: Sendable, Hashable, Identifiable {
    public var rule: Rule
    public var checks: [RuleCheck]
    public var decided: Bool

    public var id: UUID { rule.id }
    public var failed: [RuleCheck] { checks.filter { !$0.passed } }
    public var applies: Bool { checks.allSatisfy(\.passed) }
}

extension RuleEngine {
    public static let explainedRuleLimit = 5
    static let explainedMissLimit = 2

    public func explain(_ request: ConnectionRequest, now: Date = Date()) -> [RuleExplanation] {
        let decider = evaluate(request, now: now).matchedRuleID
        var best: [UUID: RuleExplanation] = [:]
        for candidate in configuration.rules where candidate.action != .pass || candidate.scheduledAction != nil {
            let rule = current(candidate, at: now)
            guard rule.action != .pass else { continue }
            let explanation = RuleExplanation(rule: rule, checks: checks(of: candidate, as: rule, request, now: now), decided: rule.id == decider)
            if let kept = best[rule.id], kept.failed.count <= explanation.failed.count { continue }
            best[rule.id] = explanation
        }
        let relevant = best.values.filter { e in
            if e.decided { return true }
            let passed = { (kind: RuleCheck.Kind) in e.checks.first { $0.kind == kind }?.passed ?? true }
            guard passed(.application), e.failed.count <= Self.explainedMissLimit else { return false }
            return e.rule.condition.app != .any || (e.rule.condition.server != .any && passed(.server))
        }
        let sorted = relevant.sorted { a, b in
            if a.decided != b.decided { return a.decided }
            if a.failed.count != b.failed.count { return a.failed.count < b.failed.count }
            return a.rule.createdAt > b.rule.createdAt
        }
        return Array(sorted.prefix(Self.explainedRuleLimit))
    }

    func checks(of written: Rule, as rule: Rule, _ request: ConnectionRequest, now: Date) -> [RuleCheck] {
        var out: [RuleCheck] = []
        if !written.isEnabled { out.append(RuleCheck(.turnedOn, false)) }
        if let group = configuration.groups.first(where: { $0.id == written.groupID }) {
            if !group.isEnabled { out.append(RuleCheck(.groupOn, false)) }
            else if !activeGroupIDs.contains(group.id) { out.append(RuleCheck(.inProfile, false)) }
        } else {
            out.append(RuleCheck(.groupOn, false))
        }
        if written.lifetime.isExpired(at: now) { out.append(RuleCheck(.notExpired, false)) }
        if written.scheduleID != nil, written.scheduledAction == nil { out.append(RuleCheck(.schedule, isOpen(written.scheduleID, at: now))) }
        if written.sectionScheduleID != nil { out.append(RuleCheck(.sectionSchedule, isOpen(written.sectionScheduleID, at: now))) }
        if case .group(let id) = written.condition.app, let schedule = appGroupSchedules[id] {
            out.append(RuleCheck(.appGroupSchedule, isOpen(schedule, at: now)))
        }
        out += conditionChecks(rule, request, now: now)
        if rule.vpn == .required { out.append(RuleCheck(.vpn, !leavesOutsideVPN(request))) }
        if let guarded = rule.exitCountry {
            out.append(RuleCheck(.exitCountry, !asksExitCountry(request) || guarded.permits(exit: configuration.exitCountry(through: request.interface))))
        }
        return out
    }

    private func conditionChecks(_ rule: Rule, _ request: ConnectionRequest, now: Date) -> [RuleCheck] {
        let c = rule.condition
        let neutral = RuleCondition(direction: .both)
        func check(_ kind: RuleCheck.Kind, _ set: (inout RuleCondition) -> Void) -> RuleCheck {
            var only = neutral
            set(&only)
            return RuleCheck(kind, matches(only, request, action: rule.action, helpers: rule.coversHelpers == true, at: now))
        }
        var out: [RuleCheck] = []
        if c.app != .any { out.append(check(.application) { $0.app = c.app }) }
        if c.verifiedOnly { out.append(check(.verifiedDeveloper) { $0.verifiedOnly = true }) }
        if let owner = c.owner { out.append(check(.owner) { $0.owner = owner }) }
        if let script = c.script { out.append(check(.script) { $0.script = script }) }
        if let via = c.via { out.append(check(.startedBy) { $0.via = via }) }
        if let activity = c.whileInterface { out.append(check(.whileInterface) { $0.whileInterface = activity }) }
        if c.server != .any { out.append(check(.server) { $0.server = c.server }) }
        if c.geo != .any { out.append(check(.country) { $0.geo = c.geo }) }
        if c.port != .any { out.append(check(.port) { $0.port = c.port }) }
        if c.transport != .any { out.append(check(.transport) { $0.transport = c.transport }) }
        out.append(check(.direction) { $0.direction = c.direction })
        if c.interface != .any { out.append(check(.interface) { $0.interface = c.interface }) }
        return out
    }
}
