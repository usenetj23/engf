import Foundation
import ENGFCore

extension RuleSeparator.Automatic {
    static func of(_ rule: Rule, among offered: Set<Self>) -> Self? {
        if rule.goesFirst { return nil }
        if rule.isUnapproved, offered.contains(.unapproved) { return .unapproved }
        if rule.lifetime != .forever, rule.groupID != Scanners.groupID, offered.contains(.temporary) { return .temporary }
        return nil
    }
}

extension [RuleSeparator] {
    func holder(of id: UUID, group: UUID? = nil, automatic: RuleSeparator.Automatic? = nil) -> RuleSeparator? {
        automatic.flatMap { kind in first { $0.automatic == kind } }
            ?? first { $0.members.contains(id) }
            ?? group.flatMap { group in first { $0.heldGroups.contains(group) && $0.excluded?.contains(id) != true } }
    }

    func holder(ofGroup id: UUID) -> RuleSeparator? { first { $0.heldGroups.contains(id) } }

    func holder(for rule: Rule) -> RuleSeparator? {
        holder(of: rule.id, group: rule.goesFirst ? nil : rule.groupID,
               automatic: RuleSeparator.Automatic.of(rule, among: Set(compactMap(\.automatic))))
    }
}

extension AppModel {
    @discardableResult
    public func addSeparator(name: String, color: GroupColor) -> RuleSeparator {
        let separator = RuleSeparator(name: name, color: color)
        changeSections(.add(new: separator), by: .user)
        return separator
    }

    public func addAutomaticSeparator(_ kind: RuleSeparator.Automatic) {
        guard !ruleSeparators.contains(where: { $0.automatic == kind }) else { return }
        var separator = RuleSeparator(name: Localization.inEnglish { kind.title }, color: kind == .temporary ? .green : .orange)
        separator.automatic = kind
        if kind == .unapproved { separator.isBelow = true }
        guard changeSections(.add(new: separator), by: .user) else { return }
        reconcileOrder(anew: Set(rules.filter { ruleSeparators.holder(for: $0)?.automatic != nil }.map(\.id)))
    }

    func automaticSeparator(draggedAs ids: [UUID]) -> UUID? {
        guard let kind = RuleSeparator.Automatic.allCases.first(where: { ids.contains($0.dragID) }) else { return nil }
        addAutomaticSeparator(kind)
        return ruleSeparators.first { $0.automatic == kind }?.id
    }

    func isHeldByState(_ id: UUID) -> Bool {
        rule(id: id).flatMap { ruleSeparators.holder(for: $0) }?.automatic != nil
    }

    @discardableResult
    private func changeSections(_ command: LiveSetup.Command, by origin: ChangeOrigin, raisesProtection: Bool = false) -> Bool {
        let before = ruleSeparators
        guard changeSetup([command], by: origin, raisesProtection: raisesProtection, isPart: true) else { return false }
        if ruleSeparators != before { persistSeparators() }
        return true
    }

    private func changeSection(_ id: UUID, by origin: ChangeOrigin = .user, raisesProtection: Bool = false, _ change: (inout RuleSeparator) -> Void) {
        guard var section = ruleSeparators.first(where: { $0.id == id }) else { return }
        change(&section)
        changeSections(.change(section), by: origin, raisesProtection: raisesProtection)
    }

    public func updateSeparator(_ separator: RuleSeparator) {
        changeSections(.change(separator), by: .user)
    }

    public func deleteSeparator(_ id: UUID) {
        changeSections(.delete(.separators, id), by: .user)
    }

    func isDecided(_ c: Connection, bySeparator id: UUID) -> Bool {
        if let ruleID = c.verdict.matchedRuleID {
            return rule(id: ruleID).flatMap { ruleSeparators.holder(for: $0) }?.id == id
        }
        return c.verdict.matchedBlocklistID.flatMap { ruleSeparators.holder(of: $0)?.id } == id
    }

    func showInMonitor(separator id: UUID) {
        navigate(to: .networkMonitor)
        monitorFocusSeparator = id
    }

    func showInMonitor(rule id: UUID) {
        navigate(to: .networkMonitor)
        monitorFocusRule = id
    }

    func focusTitle(rule id: UUID) -> String? {
        rule(id: id).map(ruleSentence) ?? blocklists.first { $0.id == id }?.name
    }

    var separatorSlots: [UUID?] {
        ruleSeparators.filter { !$0.isAtBottom }.map(\.id) + [nil] + ruleSeparators.filter(\.isAtBottom).map(\.id)
    }

    public func moveSeparator(_ id: UUID, by offset: Int) {
        var slots = separatorSlots
        guard let i = slots.firstIndex(of: id), slots.indices.contains(i + offset) else { return }
        slots.swapAt(i, i + offset)
        arrangeSeparators(slots)
    }

    public func moveSeparatorToEnd(_ id: UUID, bottom: Bool) {
        var slots = separatorSlots.filter { $0 != id }
        slots.insert(id, at: bottom ? slots.endIndex : slots.startIndex)
        arrangeSeparators(slots)
    }

    public func moveSeparator(_ id: UUID, before other: UUID?, afterRules: Bool = false) {
        guard id != other, ruleSeparators.contains(where: { $0.id == id }) else { return }
        var slots = separatorSlots.filter { $0 != id }
        guard let i = slots.firstIndex(of: other) else { return }
        slots.insert(id, at: other == nil && afterRules ? i + 1 : i)
        arrangeSeparators(slots)
    }

    private func arrangeSeparators(_ slots: [UUID?]) {
        let rules = slots.firstIndex(of: nil) ?? slots.endIndex
        changeSections(.arrangeSections(above: slots[..<rules].compactMap(\.self), below: slots[rules...].compactMap(\.self)), by: .user)
    }

    public func setSeparatorsCollapsed(_ collapsed: Bool) {
        changeSections(.collapseSections(collapsed), by: .user)
    }

    public func assign(_ ids: some Sequence<UUID>, toSeparator separatorID: UUID?, by origin: ChangeOrigin = .user) {
        changeSections(.assign(Array(ids), to: separatorID), by: origin)
    }

    public func assignGroups(_ ids: some Sequence<UUID>, toSeparator separatorID: UUID?) {
        changeSections(.assignGroups(Array(ids), to: separatorID), by: .user)
    }

    public func setSeparator(_ id: UUID, active: Bool, by origin: ChangeOrigin = .user) {
        guard ruleSeparators.first(where: { $0.id == id }).map({ $0.isActive != active }) == true else { return }
        changeSection(id, by: origin, raisesProtection: active) { $0.isOff = active ? nil : true }
    }

    public func setSeparator(_ id: UUID, keptAtBottom: Bool) {
        changeSection(id, raisesProtection: !isTopToBottom) { $0.keepsAtBottom = keptAtBottom ? true : nil }
    }

    public func setSchedule(_ scheduleID: UUID?, ofSeparator id: UUID) {
        changeSection(id) { $0.scheduleID = scheduleID }
    }

    var enforcedRules: [Rule] { enforced(rules) }

    func enforced(_ rules: [Rule]) -> [Rule] {
        let foreignGroups = Set(groups.filter { !isHere($0.machineID) }.map(\.id))
        let foreignObjects = Set(appGroups.filter { !isHere($0.machineID) }.map(\.id)
            + hostGroups.filter { !isHere($0.machineID) }.map(\.id) + portGroups.filter { !isHere($0.machineID) }.map(\.id))
        let scoped = rules.map(\.understood).map { rule in
            guard !isHere(rule.machineID) || foreignGroups.contains(rule.groupID)
                    || (!foreignObjects.isEmpty && rule.objectIDs.contains(where: foreignObjects.contains)) else { return rule }
            var other = rule
            other.isEnabled = false
            return other
        }
        guard ruleSeparators.contains(where: { !$0.isActive || $0.scheduleID != nil }) else { return scoped }
        return scoped.map { rule in
            guard let holder = ruleSeparators.holder(for: rule), !holder.isActive || holder.scheduleID != nil else { return rule }
            var enforced = rule
            if !holder.isActive { enforced.isEnabled = false }
            enforced.sectionScheduleID = holder.scheduleID
            return enforced
        }
    }

    var listSchedules: [UUID: UUID] {
        Dictionary(blocklists.compactMap { list in (existingSchedule(ruleSeparators.holder(of: list.id)) ?? groupSchedule(ofList: list.id)).map { (list.id, $0) } },
                   uniquingKeysWith: { first, _ in first })
    }

    var listGroupSchedules: [UUID: UUID]? {
        let both = ruleSubscriptions.compactMap(\.listID).compactMap { list -> (UUID, UUID)? in
            guard let own = existingSchedule(ruleSeparators.holder(of: list)), let group = groupSchedule(ofList: list), group != own, blocklist(list) != nil else { return nil }
            return (list, group)
        }
        return both.isEmpty ? nil : Dictionary(both, uniquingKeysWith: { first, _ in first })
    }

    private func groupSchedule(ofList id: UUID) -> UUID? {
        ruleSubscription(ofList: id).flatMap { existingSchedule(ruleSeparators.holder(ofGroup: $0.groupID)) }
    }

    private func existingSchedule(_ holder: RuleSeparator?) -> UUID? {
        holder?.scheduleID.flatMap { id in schedules.contains { $0.id == id } ? id : nil }
    }

    var enforcedBlocklists: [Blocklist] {
        guard ruleSeparators.contains(where: { !$0.isActive }) || blocklists.contains(where: { !isHere($0.machineID) })
                || ruleSubscriptions.contains(where: { $0.listID != nil }) else { return blocklists }
        return blocklists.map { list in
            guard ruleSeparators.holder(of: list.id)?.isActive == false || !isHere(list.machineID)
                    || ruleSubscription(ofList: list.id).map({ !isGroupInForce($0.groupID) }) ?? false else { return list }
            var off = list
            off.status = .off
            return off
        }
    }

    func suspension(of list: [RuleSeparator]) -> [[String]] {
        guard list.contains(where: { !$0.isActive || $0.scheduleID != nil }) else { return [] }
        return list.map { s in
            [s.isActive ? "on" : "off", s.automatic?.rawValue ?? "", s.scheduleID?.uuidString ?? ""] + [s.members, s.heldGroups, s.excluded ?? []].map { $0.map(\.uuidString).sorted().joined(separator: ",") }
        }
    }

    func restoreSeparators(_ separators: [RuleSeparator]) {
        guard separators != ruleSeparators else { return }
        ruleSeparators = separators
        persistSeparators()
    }

    func changeSeparators(_ change: (inout RuleSeparator) -> Void) {
        let next = ruleSeparators.map { separator in
            var separator = separator
            change(&separator)
            return separator
        }
        guard next != ruleSeparators else { return }
        put(next, over: ruleSeparators, joins: true, show: show(separators:))
        persistSeparators()
    }

    func persistSeparators() {
        guard let data = try? JSONEncoder().encode(ruleSeparators) else { return }
        persist(.setting(StoreKey.ruleSeparators, String(decoding: data, as: UTF8.self)))
    }
}
