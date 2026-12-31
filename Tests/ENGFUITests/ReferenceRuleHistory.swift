import Foundation
@testable import ENGFCore

public struct RuleSetSnapshot: Sendable, Equatable {
    public var order: [UUID]?
    public var rules: [Rule]
    public var temporary: [Rule]
    public var groups: [RuleGroup]
    public var appGroups: [AppGroup]
    public var hostGroups: [HostGroup]
    public var portGroups: [PortGroup]
    public var enabledGroups: [UUID: Set<UUID>]

    public init(rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup], hostGroups: [HostGroup], portGroups: [PortGroup], order: [UUID]? = nil,
                enabledGroups: [UUID: Set<UUID>] = [:]) {
        self.order = order
        self.enabledGroups = enabledGroups
        self.rules = rules.filter { $0.lifetime == .forever }.map { rule in
            var kept = rule
            kept.matchCount = 0
            kept.lastMatchedAt = nil
            return kept
        }
        temporary = rules.filter { $0.lifetime != .forever }
        self.groups = groups
        self.appGroups = appGroups
        self.hostGroups = hostGroups
        self.portGroups = portGroups
    }

    public static func == (a: RuleSetSnapshot, b: RuleSetSnapshot) -> Bool {
        a.rules == b.rules && a.groups == b.groups && a.appGroups == b.appGroups && a.hostGroups == b.hostGroups
            && a.portGroups == b.portGroups && a.orderDiffers(from: b) == false
    }

    func orderDiffers(from old: RuleSetSnapshot) -> Bool {
        guard let new = order, let was = old.order else { return false }
        let shared = Set(new).intersection(was)
        return new.filter(shared.contains) != was.filter(shared.contains)
    }

    public func summary(since old: RuleSetSnapshot) -> String {
        let before = Dictionary(old.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let after = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let endedBefore = Set(old.temporary.map(\.id)), endsNow = Set(temporary.map(\.id))
        let added = after.keys.filter { before[$0] == nil && !endedBefore.contains($0) }.count
        let removed = before.keys.filter { after[$0] == nil && !endsNow.contains($0) }.count
        let changed = after.filter { id, rule in before[id].map { $0 != rule } ?? endedBefore.contains(id) }.count
            + before.keys.filter { after[$0] == nil && endsNow.contains($0) }.count
        var parts: [String] = []
        if added > 0 { parts.append(tr("added \(added) rules")) }
        if removed > 0 { parts.append(tr("deleted \(removed) rules")) }
        if changed > 0 { parts.append(tr("changed \(changed) rules")) }
        if orderDiffers(from: old) { parts.append(tr("moved rules")) }
        if groups != old.groups || appGroups != old.appGroups || hostGroups != old.hostGroups || portGroups != old.portGroups {
            parts.append(tr("changed groups"))
        }
        return parts.isEmpty ? tr("changed rules") : parts.joined(separator: ", ")
    }
}

public struct RuleLayout: Sendable, Equatable {
    public var sections: [RulesArchive.Separator]
    public var schedules: [Schedule]
    public var temporary: [Rule]
    public var order: [UUID]?

    public init(sections: [RulesArchive.Separator], schedules: [Schedule], temporary: [Rule], order: [UUID]?) {
        (self.sections, self.schedules, self.temporary, self.order) = (sections, schedules, temporary, order)
    }

    public struct Step: Sendable {
        public var from: RuleLayout
        public var to: RuleLayout
        var reversed: Step { Step(from: to, to: from) }

        public func sections(over now: [RulesArchive.Separator]) -> [RulesArchive.Separator] {
            let present = Self.byID(now), before = Self.byID(from.sections), after = Self.byID(to.sections)
            var next = to.sections.compactMap { section -> RulesArchive.Separator? in
                guard let old = before[section.id] else { return present[section.id] ?? section }
                return present[section.id].map { $0.changed(from: old, to: section) }
            }
            for section in now where after[section.id] == nil {
                guard let old = before[section.id] else { next.append(section); continue }
                var rest = section
                rest.members.removeAll(where: old.members.contains)
                rest.groups.removeAll(where: old.groups.contains)
                if !rest.members.isEmpty || !rest.groups.isEmpty { next.append(rest) }
            }
            return next.filter { !$0.isBelow } + next.filter(\.isBelow)
        }

        public func schedules(over now: [Schedule], isUsed: (UUID) -> Bool) -> [Schedule] {
            let present = Set(now.map(\.id)), after = Set(to.schedules.map(\.id))
            return now.filter { schedule in after.contains(schedule.id) || !from.schedules.contains(schedule) || isUsed(schedule.id) }
                + to.schedules.filter { schedule in !present.contains(schedule.id) && !from.schedules.contains { $0.id == schedule.id } }
        }

        public var returning: [Rule] { to.temporary.filter { rule in !from.temporary.contains { $0.id == rule.id } } }
        public var leaving: Set<UUID> { Set(from.temporary.map(\.id)).subtracting(to.temporary.map(\.id)) }

        private static func byID(_ sections: [RulesArchive.Separator]) -> [UUID: RulesArchive.Separator] {
            Dictionary(sections.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        }
    }
}

private extension RulesArchive.Separator {
    func changed(from old: Self, to new: Self) -> Self {
        var next = self
        func take<Value: Equatable>(_ path: WritableKeyPath<Self, Value>) {
            if self[keyPath: path] == old[keyPath: path] { next[keyPath: path] = new[keyPath: path] }
        }
        func merge(_ path: WritableKeyPath<Self, [UUID]>) {
            let (was, will) = (Set(old[keyPath: path]), Set(new[keyPath: path])), here = self[keyPath: path]
            next[keyPath: path] = here.filter { will.contains($0) || !was.contains($0) } + new[keyPath: path].filter { !was.contains($0) && !here.contains($0) }
        }
        take(\.name); take(\.color); take(\.isBelow); take(\.isOff); take(\.automatic); take(\.scheduleID); take(\.keepsAtBottom)
        merge(\.members); merge(\.groups); merge(\.excluded)
        return next
    }
}

public struct RuleHistory: Sendable {
    public static let limit = 10

    struct Entry: Sendable {
        var before: RuleSetSnapshot
        var summary: String
        var layout: RuleLayout.Step?
    }

    private var current: RuleSetSnapshot?
    private var layout: RuleLayout?
    private var undoStack: [Entry] = []
    private var redoStack: [Entry] = []

    public init() {}

    public var undoSummary: String? { undoStack.last?.summary }
    public var redoSummary: String? { redoStack.last?.summary }

    public mutating func note(layout: RuleLayout) { self.layout = layout }

    public mutating func observe(_ now: RuleSetSnapshot, layout after: () -> RuleLayout? = { nil }) {
        let step = layout.flatMap { before in after().flatMap { $0 == before ? nil : RuleLayout.Step(from: $0, to: before) } }
        layout = nil
        guard let was = current else { current = now; return }
        guard now != was || step != nil else { current = now; return }
        undoStack.append(Entry(before: was, summary: now.summary(since: was), layout: step))
        if undoStack.count > Self.limit { undoStack.removeFirst(undoStack.count - Self.limit) }
        redoStack.removeAll()
        current = now
    }

    public mutating func note(enabledGroups: [UUID: Set<UUID>]) { current?.enabledGroups = enabledGroups }

    public mutating func absorb(_ now: RuleSetSnapshot, isSame: (Rule, Rule) -> Bool) {
        guard let was = current else { current = now; return }
        guard now != was else { current = now; return }
        let before = Dictionary(was.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let after = Dictionary(now.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let added = now.rules.filter { before[$0.id] == nil }, groups = now.groups.filter { group in !was.groups.contains { $0.id == group.id } }
        let changed = before.filter { after[$0.key] != $0.value }
        func taken(_ entry: Entry) -> Entry {
            var entry = entry
            let known = Set(entry.before.rules.map(\.id)), knownGroups = Set(entry.before.groups.map(\.id))
            let missing = added.filter { rule in !known.contains(rule.id) && !entry.before.rules.contains { isSame(rule, $0) } }
            entry.before.rules = entry.before.rules.compactMap { rule in changed[rule.id] == rule ? after[rule.id] : rule } + missing
            entry.before.temporary.removeAll { rule in added.contains { $0.id == rule.id } }
            entry.before.groups += groups.filter { !knownGroups.contains($0.id) }
            for (profile, on) in now.enabledGroups { entry.before.enabledGroups[profile]?.formUnion(on.intersection(groups.map(\.id)).subtracting(knownGroups)) }
            return entry
        }
        undoStack = undoStack.map(taken)
        redoStack = redoStack.map(taken)
        current = now
    }

    public mutating func undo() -> (rules: RuleSetSnapshot, layout: RuleLayout.Step?)? { Self.step(from: &undoStack, to: &redoStack, &current) }

    public mutating func redo() -> (rules: RuleSetSnapshot, layout: RuleLayout.Step?)? { Self.step(from: &redoStack, to: &undoStack, &current) }

    private static func step(from: inout [Entry], to: inout [Entry], _ current: inout RuleSetSnapshot?) -> (rules: RuleSetSnapshot, layout: RuleLayout.Step?)? {
        guard let now = current, let entry = from.popLast() else { return nil }
        to.append(Entry(before: now, summary: entry.summary, layout: entry.layout?.reversed))
        current = entry.before
        return (entry.before, entry.layout)
    }
}
