import Foundation
import ENGFCore

extension AppModel {
    static func slot(after orders: some Sequence<Int>) -> Int { (orders.max() ?? -1) + 1 }

    func endOfGroup(_ groupID: UUID) -> Int { Self.slot(after: rules.lazy.filter { $0.groupID == groupID }.map(\.sortOrder)) }

    func saveRules(_ changed: [Rule], apply: Bool = true) {
        guard !changed.isEmpty else { return }
        persist(.rules(changed))
        if apply { pushConfiguration() }
    }

    func dropRules(_ ids: Set<UUID>, forSync: Bool = false, apply: Bool = true, saves: Bool = true) {
        guard !ids.isEmpty else { return }
        let shared = forSync ? ids.subtracting(subscribedRuleIDs) : []
        rules.removeAll { ids.contains($0.id) }
        if let selected = selectedRuleID, ids.contains(selected) { selectedRuleID = nil }
        recordSyncDeletions(shared)
        switch (dropLists(ofRules: ids), saves) {
        case (true, true): saveWithLists([], deleting: ids)
        case (true, false): persistHostGroups()
        case (false, true): persist(.deleteRules(Array(ids)))
        case (false, false): break
        }
        if apply { pushConfiguration() }
    }

    private func editRules(_ ids: some Sequence<UUID>, apply: Bool = true, _ change: (inout Rule) -> Bool) {
        var next = rules
        var changed: [Rule] = []
        for id in ids {
            guard let i = index(ofRule: id), change(&next[i]) else { continue }
            changed.append(next[i])
        }
        guard !changed.isEmpty else { return }
        rules = next
        saveRules(changed, apply: apply)
    }

    public func validate(_ rule: Rule) -> [String] { RuleValidator.validate(rule) }

    @discardableResult
    public func addRule(_ rule: Rule) -> Rule? {
        let problems = validate(rule)
        guard problems.isEmpty else { fail("Can’t create the rule", problems[0]); return nil }
        var placed = rule
        placed.sortOrder = endOfGroup(rule.groupID)
        rules.append(placed)
        clearSyncDeletions(for: [placed.id])
        saveRules([placed])
        return placed
    }

    @discardableResult
    public func addCatchAllRule() -> Rule? {
        guard let g = defaultGroup else {
            fail("No rule group", "Create a rule group before adding a catch-all rule.")
            return nil
        }
        let condition = RuleCondition(app: .any, server: .any, port: .any, transport: .any, direction: .both)
        return addRule(Rule(name: "Catch-All",
                            notes: "Blocks everything no earlier rule allows. Add specific allow rules above this one.",
                            action: .deny, condition: condition, groupID: g.id))
    }

    @discardableResult
    public func updateRule(_ rule: Rule, by origin: ChangeOrigin = .user) -> Bool { updateRules([rule], by: origin) }

    @discardableResult
    func updateRules(_ changes: [Rule], by origin: ChangeOrigin = .user) -> Bool {
        let wanted = Dictionary(changes.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })
        let loosens = wanted.values.contains { edited in rule(id: edited.id).map { !RuleTightening.onlyTightens($0, to: edited) } ?? false }
        guard !loosens || permitsChange(by: origin) else { return false }
        editRules(changes.map(\.id)) { current in
            guard let edited = wanted[current.id] else { return false }
            if BuiltInRules.isBuiltIn(ruleID: edited.id), !BuiltInRules.sameBehaviour(edited, as: current) {
                fail(Self.builtInTitle, Self.builtInEditMessage)
                return false
            }
            if let problem = validate(edited).first { fail("Can’t save the rule", problem); return false }
            current = edited
            current.modifiedAt = Date()
            return true
        }
        return true
    }

    @discardableResult
    public func deleteRule(_ id: UUID, by origin: ChangeOrigin = .user) -> Bool {
        guard rule(id: id) != nil else { return false }
        guard !BuiltInRules.isBuiltIn(ruleID: id) else { fail(Self.builtInTitle, Self.builtInDeleteMessage); return false }
        guard permitsChange(by: origin) else { return false }
        if origin != .app { newAppRulesDeleted([id]) }
        dropRules([id], forSync: true)
        return true
    }

    @discardableResult
    func deleteRules(_ ids: [UUID], by origin: ChangeOrigin = .user) -> Bool {
        let builtIn = ids.filter(BuiltInRules.isBuiltIn(ruleID:))
        if !builtIn.isEmpty { fail(Self.builtInTitle, Self.builtInDeleteMessage) }
        let doomed = Set(ids).subtracting(builtIn).filter { index(ofRule: $0) != nil }
        guard !doomed.isEmpty else { return true }
        guard permitsChange(by: origin) else { return false }
        if origin != .app { newAppRulesDeleted(doomed) }
        dropRules(doomed, forSync: true)
        return true
    }

    @discardableResult
    public func removeRules(_ ids: [UUID], by origin: ChangeOrigin = .user) -> Bool {
        deleteRules(ids, by: origin)
    }

    @discardableResult
    public func duplicateRule(_ id: UUID) -> Rule? {
        guard let original = rule(id: id) else { return nil }
        var copy = original
        copy.id = UUID()
        copy.createdAt = Date()
        copy.modifiedAt = nil
        copy.matchCount = 0
        copy.lastMatchedAt = nil
        copy.name = original.name.isEmpty ? "" : original.name + " copy"
        guard original.condition.server == .group(id), let list = hostGroups.first(where: { $0.id == id }) else { return addRule(copy) }
        copy.condition.server = .group(copy.id)
        return changeRulesTogether {
            var own = list
            own.id = copy.id
            hostGroups.append(own)
            persistHostGroups()
            return addRule(copy)
        }
    }

    public func toggleRule(_ id: UUID) {
        guard let current = rule(id: id) else { return }
        setRulesEnabled([id], !current.isEnabled)
    }

    public func setRuleEnabled(_ id: UUID, _ enabled: Bool, by origin: ChangeOrigin = .user) { setRulesEnabled([id], enabled, by: origin) }

    func setRulesEnabled(_ ids: [UUID], _ enabled: Bool, by origin: ChangeOrigin = .user) {
        guard enabled || !ids.contains(where: { rule(id: $0)?.isEnabled == true }) || permitsChange(by: origin) else { return }
        editRules(ids) { rule in
            guard rule.isEnabled != enabled else { return false }
            rule.isEnabled = enabled
            rule.modifiedAt = Date()
            return true
        }
    }

    public func approveRule(_ id: UUID) { approveRules([id]) }

    public func approveAllUnapproved() { approveRules(rules.filter(\.isUnapproved).map(\.id)) }

    private func approveRules(_ ids: [UUID]) {
        let moves = isTopToBottom && ids.contains { id in
            rule(id: id).map { $0.isUnapproved && ruleSeparators.holder(for: $0)?.automatic == .unapproved } ?? false
        }
        guard !moves || permitsChange(by: .user) else { return }
        editRules(ids, apply: false) { rule in
            guard rule.isUnapproved else { return false }
            rule.isUnapproved = false
            return true
        }
    }

    public func setRuleAction(_ id: UUID, _ action: RuleAction) {
        guard var edited = rule(id: id) else { return }
        edited.action = action
        updateRule(edited)
    }

    public func setRulePriority(_ id: UUID, _ isPriority: Bool) {
        guard var edited = rule(id: id), edited.isPriority != isPriority else { return }
        edited.isPriority = isPriority
        updateRule(edited)
    }

    public func moveRules(in group: RuleGroup, fromOffsets: IndexSet, toOffset: Int) {
        var listed = rules(in: group).map(\.id)
        listed.move(fromOffsets: fromOffsets, toOffset: toOffset)
        let place = Dictionary(uniqueKeysWithValues: listed.enumerated().map { ($1, $0) })
        for i in rules.indices { if let at = place[rules[i].id] { rules[i].sortOrder = at } }
        persist(.rules(listed.compactMap { rule(id: $0) }))
    }

    public func moveRule(_ id: UUID, toGroup groupID: UUID) {
        guard var moved = rule(id: id), moved.groupID != groupID, group(id: groupID) != nil,
              !BuiltInRules.isBuiltIn(ruleID: id) else { return }
        moved.groupID = groupID
        moved.sortOrder = endOfGroup(groupID)
        updateRule(moved)
    }

    @discardableResult
    public func setDecision(_ action: RuleAction, for c: Connection) -> Rule? {
        guard let server = serverForRule(c) else { return nil }
        let condition = RuleCondition(app: .app(c.app.ref()), server: server, port: .single(c.servicePort), transport: .any,
                                      direction: c.direction == .incoming ? .incoming : .outgoing)
        let decided: Rule
        let existed: Bool
        let holders = rules.filter { $0.action != action && RuleFolding.holds(condition, $0, in: hostGroups) }
        if !holders.isEmpty {
            guard permitsChange(by: .user, raisesProtection: action == .deny || holders.allSatisfy { $0.action == .allow }) else { return nil }
        }
        let takeOffLists = { [self] in
            for holder in holders {
                guard let entry = RuleFolding.entry(for: server), !removeServer(entry, fromListOf: holder.id) else { continue }
                dropRules([holder.id], forSync: true)
            }
        }
        if var lasting = rules.first(where: { $0.condition == condition && $0.lifetime == .forever && $0.action != .pass }) {
            lasting.action = action
            let isUpdated = changeRulesTogether { () -> Bool in
                guard updateRule(lasting) else { return false }
                takeOffLists()
                return true
            }
            guard isUpdated else { return nil }
            (decided, existed) = (lasting, true)
        } else if holders.isEmpty, let holder = rules.first(where: { RuleFolding.holds(condition, $0, in: hostGroups) }) {
            (decided, existed) = (holder, true)
        } else {
            guard let group = ruleGroup(forNewRuleOf: c.app) else { fail("No rule group", "Create a rule group first."); return nil }
            let made = changeRulesTogether { () -> Rule? in
                takeOffLists()
                return addRule(Rule(action: action, condition: condition, groupID: group.id))
            }
            guard let added = made else { return nil }
            (decided, existed) = (added, false)
        }
        let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
        guard ensureDecides(decided, for: request, by: existed ? .user : .app) else { return nil }
        reevaluateVerdictNow(ofFlow: c.id)
        return decided
    }

    @discardableResult
    public func setAppWideDecision(_ action: RuleAction, for app: AppIdentity) -> Rule? {
        if var current = appWideRule(for: app, action: action) {
            current.action = action
            current.isEnabled = true
            updateRule(current)
            return current
        }
        guard let g = ruleGroup(forNewRuleOf: app) else { fail("No rule group", "Create a rule group first."); return nil }
        let added = addRule(Rule(action: action, condition: appWideCondition(for: app, action: action), groupID: g.id))
        if action == .deny { placeOnTop(added) }
        return added
    }

    public func appDidQuit(appID: String) {
        let versioned = VersionedPath.pattern(for: appID)
        let ended = rules.filter { rule in
            guard rule.lifetime == .untilQuit, case .app(let ref) = rule.condition.app else { return false }
            if ref.bundleID == appID { return true }
            guard let path = ref.path else { return false }
            return path == appID || path == versioned
        }
        dropRules(Set(ended.map(\.id)))
    }
}
