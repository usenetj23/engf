import Foundation
@testable import ENGFCore


extension RuleEngine {
    private static let explainedMissLimit = 2

    func referenceExplain(_ request: ConnectionRequest, now: Date = Date()) -> [RuleExplanation] {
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
            return a.rule.createdAt != b.rule.createdAt ? a.rule.createdAt > b.rule.createdAt : a.rule.id.uuidString > b.rule.id.uuidString
        }
        return Array(sorted.prefix(Self.explainedRuleLimit))
    }

    private func checks(of written: Rule, as rule: Rule, _ request: ConnectionRequest, now: Date) -> [RuleCheck] {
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

    func referenceHasNamedServerRule(for app: AppIdentity, now: Date = Date()) -> Bool {
        configuration.rules.contains { rule in
            guard rule.isEnabled, activeGroupIDs.contains(rule.groupID), isInForce(rule, at: now) else { return false }
            switch rule.condition.server {
            case .host, .domain, .regex: break
            case .group(let id):
                guard hostMatchers[id]?.contains(where: { if case .cidr = $0 { false } else { true } }) == true else { return false }
            case .any, .cidr, .network, .unsupported: return false
            }
            switch rule.condition.app {
            case .any: return false
            case .app(let ref): return ref.matches(app)
            case .group(let id): return configuration.appGroups.first(where: { $0.id == id })?.contains(app) == true
            case .tag(let tag): return (tagGroups[tag] ?? []).contains { $0.contains(app) }
            case .appleServices: return AppleServices.contains(app)
            case .developer(let developer): return developer.matches(app)
            }
        }
    }

    static func referencePrecedenceOrder(rules: [Rule], blocklists: [Blocklist]) -> [UUID] {
        let passing = rules.filter { $0.action == .pass }.map(\.id)
        let sorted = rules.filter { $0.action != .pass }.sorted(by: beats)
        let lists = sorted.firstIndex { !$0.isPriority && $0.condition.specificity.serverRank == 0 } ?? sorted.endIndex
        return passing + sorted[..<lists].map(\.id) + blocklists.map(\.id) + sorted[lists...].map(\.id)
    }

    private static func beats(_ a: Rule, _ b: Rule) -> Bool {
        if a.isPriority != b.isPriority { return a.isPriority }
        let (ours, theirs) = (a.condition.specificity, b.condition.specificity)
        if ours != theirs { return ours > theirs }
        if a.action != b.action { return a.action.strictness > b.action.strictness }
        if a.createdAt != b.createdAt { return a.createdAt > b.createdAt }
        return a.id.uuidString > b.id.uuidString
    }
}

struct ReferenceRuleList {
    let rules: [Rule], appGroups: [AppGroup]

    func naming(_ app: AppIdentity) -> [Rule] {
        rules.filter { rule in
            switch rule.condition.app {
            case .any: false
            case .app(let ref): ref.matches(app)
            case .group(let id): appGroups.first { $0.id == id }?.contains(app) ?? false
            case .tag(let tag): appGroups.contains { $0.tags.contains(tag) && $0.contains(app) }
            case .appleServices: AppleServices.contains(app)
            case .developer(let developer): developer.matches(app)
            }
        }
    }

    func reaching(_ app: AppIdentity) -> [Rule] {
        let own = Set(naming(app).map(\.id))
        let affecting = rules.filter { rule in
            guard rule.action != .pass else { return false }
            if case .any = rule.condition.app { return true }
            if own.contains(rule.id) { return true }
            guard rule.coversHelpers == true, case .app(let ref) = rule.condition.app else { return false }
            return ref.contains(toolIn: app)
        }
        let position = Dictionary(RuleEngine.referencePrecedenceOrder(rules: affecting, blocklists: []).enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        return affecting.sorted { position[$0.id] ?? .max < position[$1.id] ?? .max }
    }
}
