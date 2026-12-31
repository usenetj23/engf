import ENGFRust
import Foundation

extension Store {
    public struct SetupCopyMissing: LocalizedError {
        public let reason: any Error
        public var rules: Set<UUID> = []
        public var removals: Set<UUID> = []
        public var isWholeSet = false
        public var isRefused = false
        public var isAboutCopy = true
        public var isWaiting: Bool { reason is GroupNotSaved }

        public var errorDescription: String? {
            guard isAboutCopy, let error = reason as? SQLiteError, !error.isAboutTheDisk else { return reason.localizedDescription }
            return tr("The copy of your setup could not be made or read (SQLite error \(String(error.code))).")
        }
    }

    private struct GroupNotSaved: LocalizedError {
        var errorDescription: String? { tr("The group is not saved yet.") }
    }

    struct HeldRules {
        let ids: Set<UUID>
        let reason: any Error
        let blocks: Bool
        fileprivate let rules: [Rule]
    }

    func savingGroups(_ ids: [UUID], as changed: [AppGroup], _ save: () throws -> Void) throws {
        do {
            try copySetupBeforeWriting()
            let gone = Set(ids).subtracting(changed.map(\.id))
            if !gone.isEmpty, mayMissGroups, try allSavedRules().contains(where: { rule in gone.contains { rule.condition.app == .group($0) } }) {
                throw SetupCopyMissing(reason: GroupNotSaved())
            }
            try save()
            refusedGroups.subtract(ids)
            narrowedGroups = narrowedGroups.filter { !ids.contains($0.id) }
            widenedGroups = widenedGroups.filter { !ids.contains($0.id) }
            noteUnsaved()
        } catch {
            refusedGroups.formUnion(ids)
            let stricter = noteNarrowed(ids, as: changed)
            noteUnsaved()
            var missing = error as? SetupCopyMissing ?? SetupCopyMissing(reason: error, isAboutCopy: false)
            missing.rules.formUnion(stricter)
            throw missing
        }
    }

    private func noteNarrowed(_ ids: [UUID], as changed: [AppGroup]) -> Set<UUID> {
        do {
            let saved = try savedAppGroups()
            narrowedGroups = narrowedGroups.filter { !ids.contains($0.id) } + saved.filter { group in
                ids.contains(group.id) && changed.first { $0.id == group.id }.map { !group.isWithin($0) } ?? true
            }
            widenedGroups = widenedGroups.filter { !ids.contains($0.id) } + changed.filter { group in
                saved.first { $0.id == group.id }.map { !group.isWithin($0) } ?? true
            }
            let allowed = try allSavedRules().filter { rule in rule.mayAllow && narrowedGroups.contains { $0.isNamed(by: rule) } }
            try write(rules: allowed.map(\.withoutAllowing), without: nil)
            for rule in allowed { waitingRules[rule.id] = .init(group: rule.groupID, blocks: false) }
            return Set(allowed.map(\.id))
        } catch {
            storeLog.error("Rules for groups that are not saved stay as they are: \(String(describing: error), privacy: .public)")
            return []
        }
    }

    private var mayMissGroups: Bool {
        isCopyMissing || !refusedGroups.isEmpty || !refusedRuleGroups.isEmpty || !waitingRules.isEmpty || isSetRefused
    }

    func heldBack(_ rules: [Rule], with groups: [RuleGroup] = []) throws -> HeldRules? {
        guard mayMissGroups, !rules.isEmpty else { return nil }
        var reason: any Error = GroupNotSaved()
        do { try copySetupBeforeWriting() } catch let error as SetupCopyMissing { reason = error.reason }
        guard mayMissGroups else { return nil }
        if isSetRefused { return HeldRules(ids: Set(rules.map(\.id)), reason: reason, blocks: true, rules: rules) }
        let there = try Set(db.query(.appGroupIds, []) { $0.text(0) })
        let ruleGroups = try Set(db.query(.ruleGroupIds, []) { $0.text(0) }).union(groups.map(\.id.uuidString))
        var held = rules.filter { rule in
            if case .group(let id) = rule.condition.app, !there.contains(id.uuidString) { return true }
            if !ruleGroups.contains(rule.groupID.uuidString) { return true }
            return rule.mayAllow && narrowedGroups.contains { $0.isNamed(by: rule) }
        }
        let given = Set(rules.map(\.id))
        let blocksLess = try !widenedGroups.isEmpty && (rules + allSavedRules().filter { !given.contains($0.id) })
            .contains { rule in rule.holdsBack && widenedGroups.contains { $0.isNamed(by: rule) } }
        let blocks = blocksLess || held.contains(where: \.holdsBack)
        if blocks || waitingRules.contains(where: { $0.value.blocks && !given.contains($0.key) }) {
            let ids = Set(held.map(\.id))
            held += try rules.filter { rule in
                guard rule.mayAllow, !ids.contains(rule.id) else { return false }
                return try savedRules([rule.id]).first.map { RuleTightening.mayLoosen($0, to: rule) } ?? true
            }
        }
        return held.isEmpty ? nil : HeldRules(ids: Set(held.map(\.id)), reason: reason, blocks: blocks, rules: held)
    }

    func copyBeforeSaving(list id: UUID) throws {
        do { try copySetupBeforeWriting() } catch {
            refusedLists.insert(id)
            noteUnsaved()
            throw error
        }
    }

    func copyBeforeSaving(_ update: RuleGroupWrite) throws {
        do { try copySetupBeforeWriting() } catch {
            refusedRuleGroups.formUnion(update.groups.map(\.id) + [update.deletedGroup].compactMap(\.self))
            for rule in update.added { waitingRules[rule.id] = .init(group: rule.groupID, blocks: rule.holdsBack) }
            noteUnsaved()
            guard var missing = error as? SetupCopyMissing else { throw error }
            missing.isRefused = true
            let held = HeldRules(ids: Set(update.added.map(\.id)), reason: missing.reason, blocks: false, rules: update.added)
            do { try write(rules: stricterRows(held) + savedRules(Set(update.removed)).filter(\.mayAllow).map(\.withoutAllowing), without: nil) } catch {
                storeLog.error("Rules of an update that is not saved stay as they are: \(String(describing: error), privacy: .public)")
            }
            throw missing
        }
    }

    func stricterRows(_ held: HeldRules) throws -> [Rule] {
        let now = Dictionary(held.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return try savedRules(held.ids).compactMap { saved in
            guard saved.mayAllow, let rule = now[saved.id], RuleTightening.mayLoosen(rule, to: saved) else { return nil }
            return saved.withoutAllowing
        }
    }

    func tell(_ held: HeldRules?, of rules: [Rule], removals: Set<UUID> = []) throws {
        for rule in rules { waitingRules[rule.id] = nil }
        for rule in held?.rules ?? [] { waitingRules[rule.id] = .init(group: rule.groupID, blocks: rule.holdsBack) }
        noteUnsaved()
        if let held { throw SetupCopyMissing(reason: held.reason, rules: held.ids, removals: removals) }
    }

    func noteUnsaved() {
        let isUnsaved = isLossUntold || !refusedGroups.isEmpty || !refusedLists.isEmpty || !refusedRuleGroups.isEmpty || !waitingRules.isEmpty || isSetRefused
        guard isUnsaved != hasUnsavedNote else { return }
        do {
            if isUnsaved { try setSetting(StoreKey.unsavedSetup, "1") } else { try move(setting: StoreKey.unsavedSetup, .delete) }
            hasUnsavedNote = isUnsaved
        } catch { storeLog.error("Whether all changes are saved could not be noted: \(String(describing: error), privacy: .public)") }
    }

    public func findUnsavedNote() throws -> Bool {
        isLossUntold = try setting(StoreKey.unsavedSetup) != nil
        hasUnsavedNote = isLossUntold
        return isLossUntold
    }

    public func unsavedNoteTold() {
        isLossUntold = false
        noteUnsaved()
    }

    func stayWith(_ held: HeldRules?, _ ids: [UUID]) throws -> Set<UUID> {
        guard let held else { return [] }
        guard !held.blocks else { return Set(ids) }
        return Set(try savedRules(Set(ids)).filter { saved in
            held.rules.contains { rule in
                var other = rule
                (other.id, other.createdAt, other.condition.server) = (saved.id, saved.createdAt, saved.condition.server)
                return !RuleTightening.mayLoosen(other, to: saved) && !RuleTightening.mayLoosen(saved, to: other)
            }
        }.map(\.id))
    }

    func allSavedRules() throws -> [Rule] {
        try db.query(.anyRules, []) { try? Rule.saved($0.data(0), by: decoder) }.compactMap(\.self)
    }

    func savedRules(_ ids: Set<UUID>) throws -> [Rule] {
        try ids.compactMap { id in try db.query(.rule, [.text(id.uuidString)]) { try? Rule.saved($0.data(0), by: decoder) }.first.flatMap(\.self) }
    }

    func withNamedObjects(_ value: String, for key: String) throws -> String {
        guard mayMissGroups || !refusedLists.isEmpty, [StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules, StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder, StoreKey.ruleSubscriptions].contains(key)
        else { return value }
        if key == StoreKey.ruleSubscriptions {
            let lists = try Set(db.query(.blocklistIds, []) { $0.text(0) })
            let named = (try? JSONDecoder().decode([RuleGroupSubscription].self, from: Data(value.utf8)))?.compactMap(\.listID) ?? []
            return try named.allSatisfy { lists.contains($0.uuidString) } ? value : setting(key) ?? "[]"
        }
        let rules = try allSavedRules()
        switch key {
        case StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder:
            guard let before = try setting(key).flatMap({ try? JSONDecoder().decode([UUID].self, from: Data($0.utf8)) }),
                  let order = try? JSONDecoder().decode([UUID].self, from: Data(value.utf8)) else { return value }
            let staying = Set(rules.map(\.id) + order)
            let kept = try LiveSetup().ordered(.keep(former: before.filter(staying.contains), in: order), reading: .init(lists: [], held: []))
            return String(decoding: try JSONEncoder().encode(kept), as: UTF8.self)
        case StoreKey.hostGroups:
            return try with(value, key, HostGroup.self, named: Set(rules.compactMap { if case .group(let id) = $0.condition.server { id } else { nil } }))
        case StoreKey.portGroups:
            return try with(value, key, PortGroup.self, named: Set(rules.compactMap { if case .group(let id) = $0.condition.port { id } else { nil } }))
        default:
            let groups = try savedAppGroups()
            return try with(value, key, Schedule.self, named: Set(groups.compactMap(\.scheduleID) + rules.flatMap { [$0.scheduleID, $0.sectionScheduleID].compactMap(\.self) }))
        }
    }

    private func with<Item: Codable & Identifiable>(_ value: String, _ key: String, _: Item.Type, named: Set<UUID>) throws -> String where Item.ID == UUID {
        let decoder = JSONDecoder()
        guard let before = try setting(key).flatMap({ try? decoder.decode([Item].self, from: Data($0.utf8)) }),
              let items = try? decoder.decode([Item].self, from: Data(value.utf8)) else { return value }
        let kept = before.filter { item in named.contains(item.id) && !items.contains { $0.id == item.id } }
        return kept.isEmpty ? value : String(decoding: try JSONEncoder().encode(items + kept), as: UTF8.self)
    }
}

private extension AppGroup {
    func isWithin(_ other: AppGroup) -> Bool {
        Set(members).isSubset(of: other.members) && Set(tags).isSubset(of: other.tags) && scheduleID == other.scheduleID && machineID == other.machineID
    }

    func isNamed(by rule: Rule) -> Bool {
        switch rule.condition.app {
        case .group(let id): id == self.id
        case .tag(let tag): tags.contains(AppGroup.normalizedTag(tag))
        default: false
        }
    }
}

extension Rule {
    static func saved(_ json: Data, by decoder: JSONDecoder) throws -> Rule {
        var rule = try decoder.decode(Rule.self, from: json)
        if isNarrowed(json) { rule.hasUnknownCondition = true }
        return rule
    }

    public static func savedList(_ json: String) throws -> [Rule] {
        var rules = try JSONDecoder().decode([Rule].self, from: Data(json.utf8))
        let items = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [Any] ?? []
        for (place, item) in zip(rules.indices, items) {
            let data = try JSONSerialization.data(withJSONObject: item)
            if isNarrowed(data) { rules[place].hasUnknownCondition = true }
        }
        return rules
    }

    private static func isNarrowed(_ json: Data) -> Bool {
        json.withUnsafeBytes { engf_rule_is_narrowed($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
    }

    public var understood: Rule { hasUnknownCondition == true ? withoutAllowing : self }

    public var unknownConditionProblem: String? {
        guard hasUnknownCondition == true, mayAllow else { return nil }
        return tr("A condition of this rule comes from a newer version of eNGF. The rule does not allow anything here.")
    }

    var mayAllow: Bool { isEnabled && (action == .allow || scheduledAction == .allow) }
    var holdsBack: Bool { isEnabled && [action, scheduledAction].contains { $0 == .deny || $0 == .ask } }

    var withoutAllowing: Rule {
        var rule = self
        switch (action, scheduledAction) {
        case (.allow, .deny?), (.allow, .ask?): rule.action = scheduledAction ?? .deny
        case (.deny, .allow?), (.ask, .allow?): rule.scheduledAction = nil
        default: if mayAllow { rule.isEnabled = false }
        }
        return rule
    }
}
