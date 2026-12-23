import Foundation
import ENGFCore

nonisolated struct TrackerRulePlan: Equatable {
    var newDomains: [String] = []
    var rulesToEnable: [UUID] = []

    init(domains: [String], existing: [Rule], enablingExisting: Bool) {
        var ruleByDomain: [String: Rule] = [:]
        for rule in existing {
            guard case .domain(let domain) = rule.condition.server, ruleByDomain[domain] == nil else { continue }
            ruleByDomain[domain] = rule
        }
        for domain in domains {
            guard let rule = ruleByDomain[domain] else { newDomains.append(domain); continue }
            if enablingExisting && !rule.isEnabled { rulesToEnable.append(rule.id) }
        }
    }

    var isEmpty: Bool { newDomains.isEmpty && rulesToEnable.isEmpty }

    static func note(company: String?) -> String {
        guard let company else { return "Blocked from the Trackers report." }
        return "Tracker of " + company + ", blocked from the Trackers report."
    }
}

extension AppModel {
    public static let blockedTrackersGroupID = UUID(uuidString: "7AC4E125-0001-4000-8000-00000000B10C")!

    func trackerDomains(for app: AppIdentity) -> (blockable: [String], needed: [String]) {
        let contacts = trackerReport(range: .all).apps.first { $0.app.id == app.id }?.contacts ?? []
        var blockable = Set<String>(), needed = Set<String>()
        for contact in contacts {
            if contact.tracker.isNeeded { needed.insert(contact.tracker.name) } else { blockable.insert(contact.domain) }
        }
        return (blockable.sorted(), needed.sorted())
    }

    func trackerRules(for app: AppIdentity) -> [Rule] {
        rules.filter { rule in
            guard rule.groupID == Self.blockedTrackersGroupID, rule.action == .deny else { return false }
            if case .app(let ref) = rule.condition.app { return ref.matches(app) }
            return false
        }
    }

    public func trackerBlocking(for app: AppIdentity) -> TrackerBlocking {
        let domains = trackerDomains(for: app)
        var denied = Set<String>()
        for rule in trackerRules(for: app) where rule.isEnabled {
            if case .domain(let domain) = rule.condition.server { denied.insert(domain) }
        }
        let covered = domains.blockable.lazy.filter(denied.contains).count
        return TrackerBlocking(blockable: domains.blockable.count, blocked: covered, needed: domains.needed)
    }

    public func setTrackersBlocked(_ blocked: Bool, for app: AppIdentity, by origin: ChangeOrigin = .user) {
        if blocked {
            ensureBlockedTrackersGroup()
            return applyTrackerPlans(for: [app], enablingExisting: true)
        }
        let doomed = Set(trackerRules(for: app).map(\.id))
        guard !doomed.isEmpty, permitsChange(by: origin) else { return }
        rules.removeAll { doomed.contains($0.id) }
        if selectedRuleID.map(doomed.contains) == true { selectedRuleID = nil }
        persist(.deleteRules(Array(doomed)))
        pushConfiguration()
    }

    func extendTrackerBlocks() {
        let groupID = Self.blockedTrackersGroupID
        guard group(id: groupID)?.isEnabled == true, rules.contains(where: { $0.groupID == groupID && $0.isEnabled }) else { return }
        applyTrackerPlans(for: trackerReport(range: .all).apps.map(\.app), enablingExisting: false)
    }

    private func applyTrackerPlans(for apps: [AppIdentity], enablingExisting: Bool) {
        let groupID = Self.blockedTrackersGroupID
        var order = rules.lazy.filter { $0.groupID == groupID }.map(\.sortOrder).max() ?? -1
        var changed: [Rule] = []
        for app in apps {
            let existing = trackerRules(for: app)
            if !enablingExisting && !existing.contains(where: \.isEnabled) { continue }
            let plan = TrackerRulePlan(domains: trackerDomains(for: app).blockable, existing: existing, enablingExisting: enablingExisting)
            for id in plan.rulesToEnable {
                guard let index = rules.firstIndex(where: { $0.id == id }) else { continue }
                rules[index].isEnabled = true
                changed.append(rules[index])
            }
            let made = plan.newDomains.map { domain in
                order += 1
                let condition = RuleCondition(app: .app(app.ref()), server: .domain(domain), direction: .outgoing)
                return Rule(notes: TrackerRulePlan.note(company: trackerCatalog.match(host: domain)?.tracker.company), action: .deny,
                            condition: condition, createdAt: clock(), groupID: groupID, sortOrder: order)
            }
            rules += made
            changed += made
        }
        guard !changed.isEmpty else { return }
        persist(.rules(changed))
        pushConfiguration()
    }

    private func ensureBlockedTrackersGroup() {
        let id = Self.blockedTrackersGroupID
        guard let index = groups.firstIndex(where: { $0.id == id }) else {
            let made = RuleGroup(id: id, name: "Blocked Trackers", color: .red, sortOrder: 1 + (groups.lazy.map(\.sortOrder).max() ?? -1))
            groups.append(made)
            persist(.groups([made]))
            for index in profiles.indices where profiles[index].enabledGroupIDs.insert(id).inserted {
                persist(.profiles([profiles[index]]))
            }
            return
        }
        if !groups[index].isEnabled {
            groups[index].isEnabled = true
            persist(.groups([groups[index]]))
        }
        guard let active = profiles.firstIndex(where: { $0.id == activeProfileID }),
              profiles[active].enabledGroupIDs.insert(id).inserted else { return }
        persist(.profiles([profiles[active]]))
    }
}
