import Foundation
import ENGFCore

extension AppModel {
    static func slot(after orders: some Sequence<Int>) -> Int { (orders.max() ?? -1) + 1 }

    func endOfGroup(_ groupID: UUID) -> Int { Self.slot(after: rules.lazy.filter { $0.groupID == groupID }.map(\.sortOrder)) }

    func requireRoom(for added: Int, inPlaceOf gone: Int = 0) throws {
        guard !isSetupLost else { throw Self.blocklistError(7, tr("Quit eNGF and open it again.")) }
        guard rules.count - gone + added <= max(FilterLimits.rules, rules.count) else { throw Self.blocklistError(7, tr("There are too many of them.")) }
    }

    func bringRules(_ items: [Rule], gone: Set<UUID> = []) throws -> [Rule] {
        let items = RuleTightening.withoutDoubles(items, now: clock())
        guard !items.isEmpty || !gone.isEmpty else { return [] }
        switch changeSetup([.bringRules(items, gone: gone)], mayLoosen: { true }, isPart: true) {
        case .done(let left):
            let present = Set(left.map(\.id))
            return items.compactMap { present.contains($0.id) ? nil : rule(id: $0.id) }
        case .refused(let message): throw Self.blocklistError(7, message ?? tr("Some saved items could not be read"))
        case .declined: throw Self.blocklistError(7, tr("Some saved items could not be read"))
        }
    }

    func saveRules(_ changed: [Rule], apply: Bool = true) {
        guard !changed.isEmpty else { return }
        saveUnsavedFold()
        persist(.rules(changed))
        if apply { pushConfiguration() }
    }

    @discardableResult
    func dropRules(_ ids: Set<UUID>, forSync: Bool = false, apply: Bool = true, saves: Bool = true, by origin: ChangeOrigin? = nil) -> Bool {
        guard !ids.isEmpty else { return true }
        let shared = forSync ? ids.subtracting(subscribedRuleIDs) : []
        if let origin {
            guard changeRules(.deleteRules(Array(ids)), by: origin, first: { if origin != .app { newAppRulesDeleted(ids) } }) != nil else { return false }
        } else {
            rules.removeAll { ids.contains($0.id) }
        }
        if let selected = selectedRuleID, ids.contains(selected) { selectedRuleID = nil }
        recordSyncDeletions(shared)
        switch (dropLists(ofRules: ids), saves) {
        case (true, true): saveWithLists([], deleting: ids)
        case (false, true): persist(.deleteRules(Array(ids)))
        case (_, false): break
        }
        if apply { pushConfiguration() }
        return true
    }

    private func editRules(_ ids: [UUID], _ command: LiveSetup.Command, by origin: ChangeOrigin, apply: Bool = true) -> [LiveSetup.Left]? {
        let former = ids.map { rule(id: $0) }
        guard let left = changeRules(command, by: origin) else { return nil }
        var seen = Set<UUID>()
        saveRules(zip(ids, former).compactMap { id, former in rule(id: id).flatMap { $0 != former && seen.insert(id).inserted ? $0 : nil } }, apply: apply)
        return left
    }

    public func validate(_ rule: Rule) -> [String] { RuleValidator.validate(rule) }

    @discardableResult
    public func addRule(_ rule: Rule) -> Rule? { addRule(rule, isOnlyListed: false) }

    @discardableResult
    func addRule(_ rule: Rule, isOnlyListed: Bool) -> Rule? {
        let problems = validate(rule)
        guard problems.isEmpty else { fail(tr("Can’t create the rule"), problems[0]); return nil }
        if changeRules(.addRule(rule, isOnlyListed: isOnlyListed), by: .app) == nil {
            guard isSetupLost, index(ofRule: rule.id) == nil else { return nil }
            var placed = isOnlyListed ? rule : Scanners.chosen(rule)
            placed.sortOrder = endOfGroup(rule.groupID)
            rules.append(placed)
        }
        guard let placed = self.rule(id: rule.id) else { return nil }
        clearSyncDeletions(for: [placed.id])
        saveRules([placed])
        return placed
    }

    @discardableResult
    public func addCatchAllRule() -> Rule? {
        guard let g = defaultGroup else {
            fail(tr("No rule group"), tr("Create a rule group before adding a catch-all rule."))
            return nil
        }
        let condition = RuleCondition(app: .any, server: .any, port: .any, transport: .any, direction: .both)
        return addRule(Rule(name: "Catch-All",
                            notes: stored("Blocks everything no earlier rule allows. Add specific allow rules above this one."),
                            action: .deny, condition: condition, groupID: g.id))
    }

    @discardableResult
    public func updateRule(_ rule: Rule, by origin: ChangeOrigin = .user) -> Bool { updateRules([rule], by: origin) }

    @discardableResult
    func updateRules(_ changes: [Rule], by origin: ChangeOrigin = .user) -> Bool {
        let unusable = Set(changes.filter { if case .regex = $0.condition.server { !validate($0).isEmpty } else { false } }.map(\.id))
        guard let left = editRules(changes.map(\.id), .changeRules(changes, unusable: unusable), by: origin) else {
            return origin == .app && isSetupLost && updateWithoutLibrary(changes)
        }
        if left.contains(where: { $0.why == .builtIn }) { fail(Self.builtInTitle, Self.builtInEditMessage) }
        let invalid = changes.first { edited in left.contains { $0.id == edited.id && $0.why == .invalid } }
        if let problem = invalid.flatMap({ validate($0).first }) { fail(tr("Can’t save the rule"), problem) }
        return true
    }

    private func updateWithoutLibrary(_ changes: [Rule]) -> Bool {
        let wanted = Dictionary(changes.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })
        var next = rules, changed: [Rule] = []
        for i in next.indices {
            guard let edited = wanted[next[i].id], !BuiltInRules.isBuiltIn(ruleID: edited.id), validate(edited).isEmpty else { continue }
            next[i] = Scanners.lasting(edited)
            next[i].modifiedAt = clock()
            changed.append(next[i])
        }
        rules = next
        saveRules(changed)
        return true
    }

    func takeBackRules(_ earlier: [Rule], off: [UUID]) {
        guard !earlier.isEmpty || !off.isEmpty else { return }
        let ids = earlier.map(\.id) + off, former = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        if case .done = changeSetup([.takeBackRules(earlier, off: off)], mayLoosen: { true }, isPart: true) {
            return saveRules(Set(ids).compactMap { id in rule(id: id).flatMap { $0 != former[id] ? $0 : nil } }, apply: false)
        }
        let now = clock(), before = Dictionary(earlier.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first }), off = Set(off)
        var changed: [Rule] = []
        let next = rules.map { rule -> Rule in
            guard var back = before[rule.id] ?? (off.contains(rule.id) && rule.isEnabled ? rule : nil) else { return rule }
            if before[rule.id] == nil { back.isEnabled = false; back = Scanners.lasting(back) }
            (back.matchCount, back.lastMatchedAt, back.modifiedAt) = (rule.matchCount, rule.lastMatchedAt, now)
            changed.append(back)
            return back
        }
        rules = next
        saveRules(changed, apply: false)
    }

    @discardableResult
    public func deleteRule(_ id: UUID, by origin: ChangeOrigin = .user) -> Bool {
        guard rule(id: id) != nil else { return false }
        guard !BuiltInRules.isBuiltIn(ruleID: id) else { fail(Self.builtInTitle, Self.builtInDeleteMessage); return false }
        return dropRules([id], forSync: true, by: origin)
    }

    @discardableResult
    func deleteRules(_ ids: [UUID], by origin: ChangeOrigin = .user) -> Bool {
        let builtIn = ids.filter(BuiltInRules.isBuiltIn(ruleID:))
        if !builtIn.isEmpty { fail(Self.builtInTitle, Self.builtInDeleteMessage) }
        let doomed = Set(ids).subtracting(builtIn).filter { index(ofRule: $0) != nil }
        return dropRules(doomed, forSync: true, by: origin)
    }

    @discardableResult
    public func removeRules(_ ids: [UUID], by origin: ChangeOrigin = .user) -> Bool {
        deleteRules(ids, by: origin)
    }

    @discardableResult
    public func duplicateRule(_ id: UUID) -> Rule? {
        guard let original = rule(id: id) else { return nil }
        if let problem = validate(original).first { fail(tr("Can’t create the rule"), problem); return nil }
        let new = UUID()
        guard changeRules(.copyRule(id, as: new), by: .app) != nil, let copy = rule(id: new) else { return nil }
        guard copy.condition.server == .group(new) else { saveRules([copy]); return copy }
        saveUnsavedFold()
        saveWithLists([copy])
        pushConfiguration()
        return copy
    }

    public func toggleRule(_ id: UUID) {
        guard let current = rule(id: id) else { return }
        setRulesEnabled([id], !current.isEnabled)
    }

    public func setRuleEnabled(_ id: UUID, _ enabled: Bool, by origin: ChangeOrigin = .user) { setRulesEnabled([id], enabled, by: origin) }

    func setRulesEnabled(_ ids: [UUID], _ enabled: Bool, by origin: ChangeOrigin = .user) {
        _ = editRules(ids, .switchRules(ids, on: enabled, isOwn: origin == .app), by: origin)
    }

    public func approveRule(_ id: UUID) { approveRules([id]) }

    public func approveAllUnapproved() { approveRules(rules.filter(\.isUnapproved).map(\.id)) }

    private func approveRules(_ ids: [UUID]) {
        let moves = isTopToBottom && ids.contains { id in
            rule(id: id).map { $0.isUnapproved && ruleSeparators.holder(for: $0)?.automatic == .unapproved } ?? false
        }
        _ = editRules(ids, .approveRules(ids, moves: moves), by: .user, apply: false)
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
        placeRules(listed)
    }

    func placeRules(_ listed: [UUID]) {
        let place = Dictionary(listed.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        rules = rules.map { rule in
            guard let at = place[rule.id] else { return rule }
            var rule = rule
            rule.sortOrder = at
            return rule
        }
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
            guard !isSetupLost else { fail(tr("Couldn’t save changes"), tr("Quit eNGF and open it again.")); return nil }
        }
        let takeOffLists = { [self] in
            for holder in holders {
                guard let entry = RuleFolding.entry(for: server) else { continue }
                if removeServer(entry, fromListOf: holder.id) == .isOnlyServer { dropRules([holder.id], forSync: true) }
            }
        }
        if var lasting = rules.first(where: { $0.hasUnknownCondition != true && $0.condition == condition && $0.lifetime == .forever && $0.action != .pass }) {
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
            guard let group = ruleGroup(forNewRuleOf: c.app) else { fail(tr("No rule group"), tr("Create a rule group first.")); return nil }
            let made = changeRulesTogether { () -> Rule? in
                takeOffLists()
                return addRule(Rule(action: action, condition: condition, groupID: group.id))
            }
            guard let added = made else { return nil }
            (decided, existed) = (added, false)
        }
        let request = ConnectionRequest(c)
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
        guard let g = ruleGroup(forNewRuleOf: app) else { fail(tr("No rule group"), tr("Create a rule group first.")); return nil }
        let added = addRule(Rule(action: action, condition: appWideCondition(for: app, action: action), groupID: g.id))
        if action == .deny { placeOnTop(added) }
        return added
    }

    public func appDidQuit(appID: String) {
        dropRules(rulesEnding(.quit(app: appID, pattern: VersionedPath.pattern(for: appID))))
    }
}
