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

    func dropRules(_ ids: Set<UUID>, forSync: Bool = false, apply: Bool = true) {
        guard !ids.isEmpty else { return }
        rules.removeAll { ids.contains($0.id) }
        if let selected = selectedRuleID, ids.contains(selected) { selectedRuleID = nil }
        if forSync { recordSyncDeletions(ids) }
        persist(.deleteRules(Array(ids)))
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

    public func updateRule(_ rule: Rule) { updateRules([rule]) }

    func updateRules(_ changes: [Rule]) {
        let wanted = Dictionary(changes.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })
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
    }

    @discardableResult
    public func deleteRule(_ id: UUID) -> Bool {
        guard rule(id: id) != nil else { return false }
        guard !BuiltInRules.isBuiltIn(ruleID: id) else { fail(Self.builtInTitle, Self.builtInDeleteMessage); return false }
        dropRules([id], forSync: true)
        return true
    }

    func deleteRules(_ ids: [UUID]) {
        let builtIn = ids.filter(BuiltInRules.isBuiltIn(ruleID:))
        if !builtIn.isEmpty { fail(Self.builtInTitle, Self.builtInDeleteMessage) }
        dropRules(Set(ids).subtracting(builtIn).filter { index(ofRule: $0) != nil }, forSync: true)
    }

    public func removeRules(_ ids: [UUID]) {
        for id in ids { deleteRule(id) }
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
        return addRule(copy)
    }

    public func toggleRule(_ id: UUID) {
        guard let current = rule(id: id) else { return }
        setRulesEnabled([id], !current.isEnabled)
    }

    public func setRuleEnabled(_ id: UUID, _ enabled: Bool) { setRulesEnabled([id], enabled) }

    func setRulesEnabled(_ ids: [UUID], _ enabled: Bool) {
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
        if var lasting = rules.first(where: { $0.condition == condition && $0.lifetime == .forever && $0.action != .pass }) {
            lasting.action = action
            updateRule(lasting)
            decided = lasting
        } else {
            guard let group = ruleGroup(forNewRuleOf: c.app) else { fail("No rule group", "Create a rule group first."); return nil }
            guard let added = addRule(Rule(action: action, condition: condition, groupID: group.id)) else { return nil }
            decided = added
        }
        ensureDecides(decided, for: ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface))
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
