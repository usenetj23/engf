import Foundation
import ENGFCore

public struct RuleSeparator: Codable, Hashable, Sendable, Identifiable {
    public var id: UUID
    public var name: String
    public var color: GroupColor
    public var members: Set<UUID>
    public var isCollapsed: Bool
    public var isBelow: Bool?

    public var groups: Set<UUID>?
    public var excluded: Set<UUID>?
    public var isOff: Bool?
    public var automatic: Automatic?
    public var scheduleID: UUID?
    public var keepsAtBottom: Bool?

    public enum Automatic: String, Codable, Sendable, CaseIterable {
        case temporary, unapproved

        public var title: String { rawValue.capitalized }

        var dragID: UUID {
            UUID(uuidString: self == .temporary ? "00000000-0000-0000-0000-7e3b07a07e3b" : "00000000-0000-0000-0000-0aa707ed0aa7")!
        }

        static func of(_ rule: Rule, among offered: Set<Automatic>) -> Automatic? {
            if rule.goesFirst { return nil }
            if rule.isUnapproved, offered.contains(.unapproved) { return .unapproved }
            if rule.lifetime != .forever, rule.groupID != Scanners.groupID, offered.contains(.temporary) { return .temporary }
            return nil
        }
    }

    public init(id: UUID = UUID(), name: String, color: GroupColor, members: Set<UUID> = [], isCollapsed: Bool = false) {
        self.id = id; self.name = name; self.color = color; self.members = members; self.isCollapsed = isCollapsed
    }

    public var isAtBottom: Bool { isBelow == true }
    public var isActive: Bool { isOff != true }
    public var heldGroups: Set<UUID> { groups ?? [] }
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
        ruleSeparators.insert(separator, at: ruleSeparators.firstIndex(where: \.isAtBottom) ?? ruleSeparators.endIndex)
        persistSeparators()
        return separator
    }

    public func addAutomaticSeparator(_ kind: RuleSeparator.Automatic) {
        guard !ruleSeparators.contains(where: { $0.automatic == kind }), !isTopToBottom || permitsChange(by: .user) else { return }
        var separator = RuleSeparator(name: kind.title, color: kind == .temporary ? .green : .orange)
        separator.automatic = kind
        if kind == .temporary {
            changeSeparatorList { $0.insert(separator, at: 0) }
        } else {
            separator.isBelow = true
            changeSeparatorList { $0.insert(separator, at: $0.firstIndex(where: \.isAtBottom) ?? $0.endIndex) }
        }
    }

    func automaticSeparator(draggedAs ids: [UUID]) -> UUID? {
        guard let kind = RuleSeparator.Automatic.allCases.first(where: { ids.contains($0.dragID) }) else { return nil }
        addAutomaticSeparator(kind)
        return ruleSeparators.first { $0.automatic == kind }?.id
    }

    func isHeldByState(_ id: UUID) -> Bool {
        rule(id: id).flatMap { ruleSeparators.holder(for: $0) }?.automatic != nil
    }

    private func changeSeparatorList(_ change: (inout [RuleSeparator]) -> Void) {
        var next = ruleSeparators
        change(&next)
        joinInOrder(next)
        ruleSeparators = next
        replaceInOrder(Set(rules.filter { next.holder(for: $0)?.automatic != nil }.map(\.id)))
        persistSeparators()
    }

    public func updateSeparator(_ separator: RuleSeparator) {
        guard let i = ruleSeparators.firstIndex(where: { $0.id == separator.id }) else { return }
        var cosmetic = separator
        (cosmetic.name, cosmetic.color, cosmetic.isCollapsed) = (ruleSeparators[i].name, ruleSeparators[i].color, ruleSeparators[i].isCollapsed)
        guard cosmetic == ruleSeparators[i] || permitsChange(by: .user) else { return }
        ruleSeparators[i] = separator
        persistSeparators()
    }

    public func deleteSeparator(_ id: UUID) {
        guard ruleSeparators.contains(where: { $0.id == id }), permitsChange(by: .user) else { return }
        ruleSeparators.removeAll { $0.id == id }
        persistSeparators()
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
        let next = slots.enumerated().compactMap { position, id -> RuleSeparator? in
            guard var separator = ruleSeparators.first(where: { $0.id == id }) else { return nil }
            separator.isBelow = position > rules ? true : nil
            return separator
        }
        guard next != ruleSeparators, !isTopToBottom || permitsChange(by: .user) else { return }
        ruleSeparators = next
        persistSeparators()
    }

    public func setSeparatorsCollapsed(_ collapsed: Bool) {
        let next = ruleSeparators.map { separator in
            var separator = separator
            separator.isCollapsed = collapsed
            return separator
        }
        guard next != ruleSeparators else { return }
        ruleSeparators = next
        persistSeparators()
    }

    public func assign(_ ids: some Sequence<UUID>, toSeparator separatorID: UUID?, by origin: ChangeOrigin = .user) {
        let moved = Set(ids).subtracting(ruleSeparators.map(\.id)).filter { !isHeldByState($0) }
        guard !moved.isEmpty, ruleSeparators.first(where: { $0.id == separatorID })?.automatic == nil,
              permitsChange(by: origin) else { return }
        changeSeparators { separator in
            if separator.id == separatorID {
                separator.members.formUnion(moved)
                separator.excluded?.subtract(moved)
                return
            }
            separator.members.subtract(moved)
            if separatorID == nil {
                let held = rules.filter { moved.contains($0.id) && separator.heldGroups.contains($0.groupID) }
                if !held.isEmpty { separator.excluded = (separator.excluded ?? []).union(held.map(\.id)) }
            }
        }
    }

    public func assignGroups(_ ids: some Sequence<UUID>, toSeparator separatorID: UUID?) {
        let moved = Set(ids).intersection(groups.map(\.id))
        guard !moved.isEmpty, ruleSeparators.first(where: { $0.id == separatorID })?.automatic == nil,
              permitsChange(by: .user) else { return }
        let theirRules = Set(rules.filter { moved.contains($0.groupID) }.map(\.id))
        changeSeparators { separator in
            separator.members.subtract(theirRules)
            separator.excluded?.subtract(theirRules)
            let next = separator.id == separatorID ? separator.heldGroups.union(moved) : separator.heldGroups.subtracting(moved)
            separator.groups = next.isEmpty ? nil : next
        }
    }

    public func setSeparator(_ id: UUID, active: Bool, by origin: ChangeOrigin = .user) {
        guard let current = ruleSeparators.first(where: { $0.id == id }), current.isActive != active,
              permitsChange(by: origin, raisesProtection: active) else { return }
        changeSeparators { separator in
            if separator.id == id { separator.isOff = active ? nil : true }
        }
    }

    public func setSeparator(_ id: UUID, keptAtBottom: Bool) {
        guard ruleSeparators.first(where: { $0.id == id })?.keepsAtBottom != (keptAtBottom ? true : nil),
              !isTopToBottom || permitsChange(by: .user) else { return }
        changeSeparators { separator in
            if separator.id == id { separator.keepsAtBottom = keptAtBottom ? true : nil }
        }
    }

    public func setSchedule(_ scheduleID: UUID?, ofSeparator id: UUID) {
        guard let current = ruleSeparators.first(where: { $0.id == id }), current.scheduleID != scheduleID,
              permitsChange(by: .user) else { return }
        changeSeparators { separator in
            if separator.id == id { separator.scheduleID = scheduleID }
        }
    }

    var enforcedRules: [Rule] { enforced(rules) }

    func enforced(_ rules: [Rule]) -> [Rule] {
        let foreignGroups = Set(groups.filter { !isHere($0.machineID) }.map(\.id))
        let foreignObjects = Set(appGroups.filter { !isHere($0.machineID) }.map(\.id)
            + hostGroups.filter { !isHere($0.machineID) }.map(\.id) + portGroups.filter { !isHere($0.machineID) }.map(\.id))
        let scoped = rules.map { rule in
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
        Dictionary(blocklists.compactMap { list in (ruleSeparators.holder(of: list.id)?.scheduleID ?? groupSchedule(ofList: list.id)).map { (list.id, $0) } },
                   uniquingKeysWith: { first, _ in first })
    }

    var listGroupSchedules: [UUID: UUID]? {
        let both = ruleSubscriptions.compactMap(\.listID).compactMap { list -> (UUID, UUID)? in
            guard let own = ruleSeparators.holder(of: list)?.scheduleID, let group = groupSchedule(ofList: list), group != own, blocklist(list) != nil else { return nil }
            return (list, group)
        }
        return both.isEmpty ? nil : Dictionary(both, uniquingKeysWith: { first, _ in first })
    }

    private func groupSchedule(ofList id: UUID) -> UUID? {
        ruleSubscription(ofList: id).flatMap { ruleSeparators.holder(ofGroup: $0.groupID)?.scheduleID }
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

    private func changeSeparators(_ change: (inout RuleSeparator) -> Void) {
        let next = ruleSeparators.map { separator in
            var separator = separator
            change(&separator)
            return separator
        }
        guard next != ruleSeparators else { return }
        joinInOrder(next)
        ruleSeparators = next
        persistSeparators()
    }

    private func persistSeparators() {
        guard let data = try? JSONEncoder().encode(ruleSeparators) else { return }
        persist(.setting(StoreKey.ruleSeparators, String(decoding: data, as: UTF8.self)))
    }
}
