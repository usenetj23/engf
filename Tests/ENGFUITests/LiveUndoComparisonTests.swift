import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Undo in the library as in AppModel") struct LiveUndoComparisonTests {
    typealias Reference = LiveOrderComparisonTests.Reference

    @MainActor private struct Undo {
        var history = RuleHistory()

        static func snapshot(_ m: AppModel) -> RuleSetSnapshot {
            RuleSetSnapshot(rules: m.rules, groups: m.groups, appGroups: m.appGroups, hostGroups: m.hostGroups, portGroups: m.portGroups, order: m.evaluationOrder, enabledGroups: enabled(m))
        }
        static func enabled(_ m: AppModel) -> [UUID: Set<UUID>] { Dictionary(uniqueKeysWithValues: m.profiles.map { ($0.id, $0.enabledGroupIDs) }) }
        static func layout(_ m: AppModel) -> RuleLayout {
            RuleLayout(sections: m.ruleSeparators.map(archived), schedules: m.schedules, temporary: m.rules.filter { $0.lifetime != .forever }, order: m.evaluationOrder)
        }
        static func archived(_ s: RuleSeparator) -> RulesArchive.Separator {
            func sorted(_ ids: Set<UUID>) -> [UUID] { ids.sorted { $0.uuidString < $1.uuidString } }
            return RulesArchive.Separator(id: s.id, name: s.name, color: s.color, members: sorted(s.members), groups: sorted(s.heldGroups), excluded: sorted(s.excluded ?? []),
                                          isBelow: s.isAtBottom, isOff: !s.isActive, automatic: s.automatic?.rawValue, scheduleID: s.scheduleID, keepsAtBottom: s.keepsAtBottom)
        }
        static func section(_ s: RulesArchive.Separator) -> RuleSeparator {
            var section = RuleSeparator(id: s.id, name: s.name, color: s.color, members: Set(s.members))
            section.groups = s.groups.isEmpty ? nil : Set(s.groups)
            section.excluded = s.excluded.isEmpty ? nil : Set(s.excluded)
            section.isBelow = s.isBelow ? true : nil
            section.isOff = s.isOff ? true : nil
            section.automatic = s.automatic.flatMap(RuleSeparator.Automatic.init)
            section.scheduleID = s.scheduleID
            section.keepsAtBottom = s.keepsAtBottom == true ? true : nil
            return section
        }

        static func isSameBlock(_ rule: Rule, _ other: Rule) -> Bool {
            rule.groupID == other.groupID && rule.action == .deny && other.action == .deny && rule.condition == other.condition
                && (other.groupID == Scanners.groupID || (rule.goesFirst && other.isEnabled && other.lifetime == .forever))
        }

        struct Result { var state: Reference, hostGroups: [HostGroup], portGroups: [PortGroup], appGroups: [AppGroup], schedules: [Schedule], hasOtherSections = false }

        mutating func step(_ m: AppModel, isRedo: Bool) -> Result? {
            history.note(enabledGroups: Self.enabled(m))
            guard let (snapshot, layout) = isRedo ? history.redo() : history.undo() else { return nil }
            var state = Reference(m)
            let now = Dictionary(m.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first }), clock = m.clock()
            let ending = snapshot.temporary.filter { now[$0.id]?.lifetime == .forever }
            let running = m.rules.filter { $0.lifetime != .forever && !$0.lifetime.isExpired(at: clock) }
            let lasting = snapshot.rules.filter { rule in !Scanners.isOnlyListed(rule) || !(now[rule.id] == nil ? ending + running : ending).contains { Self.isSameBlock($0, rule) } }
            let kept = (lasting + ending).map { rule -> Rule in
                guard let current = now[rule.id] else { return rule }
                var rule = current.isEnabled ? Scanners.chosen(rule) : rule
                (rule.matchCount, rule.lastMatchedAt) = (current.matchCount, current.lastMatchedAt)
                return rule
            }
            let returning = Set(kept.map(\.id)), leaving = layout?.leaving ?? []
            func mayReturn(_ rule: Rule) -> Bool { !rule.lifetime.isExpired(at: clock) && (rule.lifetime != .untilQuit || RuleTightening.onlyBlocks(rule)) }
            let temporary = (m.rules.filter { $0.lifetime != .forever && !leaving.contains($0.id) } + (layout?.returning ?? []).filter { now[$0.id] == nil && mayReturn($0) })
                .filter { !returning.contains($0.id) }.filter { rule in !kept.contains { Self.isSameBlock(rule, $0) } }
            state.take(rules: kept + temporary)
            let used = Set(state.rules.flatMap { [$0.groupID] + $0.objectIDs }).union(AppModel.groups(named: state.rules, among: m.appGroups, unless: snapshot.appGroups))
            func putBack<T: Identifiable>(_ old: [T], over now: [T]) -> [T] where T.ID == UUID {
                let known = Set(old.map(\.id))
                return old + now.filter { used.contains($0.id) && !known.contains($0.id) }
            }
            state.groups = putBack(snapshot.groups, over: m.groups)
            var result = Result(state: state, hostGroups: putBack(snapshot.hostGroups, over: m.hostGroups), portGroups: putBack(snapshot.portGroups, over: m.portGroups),
                                appGroups: putBack(snapshot.appGroups, over: m.appGroups), schedules: m.schedules)
            state.hostGroups = result.hostGroups
            if let layout {
                let folded = Set(m.ruleSeparators.filter(\.isCollapsed).map(\.id))
                if (layout.from.order == nil) != (layout.to.order == nil), (state.order != nil) == (layout.from.order != nil) { (state.saved, state.order) = (state.order, layout.to.order) }
                state.take(layout.sections(over: m.ruleSeparators.map(Self.archived)).map { one in
                    var one = Self.section(one)
                    one.isCollapsed = folded.contains(one.id)
                    return one
                })
            }
            if state.order != nil, let order = snapshot.order { state.set(order) }
            if state.order == nil, let saved = state.saved, let order = snapshot.order { state.saved = EvaluationOrder.keeping(Set(saved).subtracting(order), of: saved, in: order) }
            state.reconcile()
            let previous = Set(m.groups.map(\.id)), present = Set(state.groups.map(\.id)), returned = present.subtracting(previous), gone = previous.subtracting(present)
            let blocking = returned.subtracting(state.rules.filter { !RuleTightening.onlyBlocks($0) }.map(\.groupID))
            for i in state.profiles.indices {
                let on = snapshot.enabledGroups[state.profiles[i].id].map(returned.intersection) ?? blocking
                state.profiles[i].enabledGroupIDs = state.profiles[i].enabledGroupIDs.subtracting(gone).subtracting(returned).union(on)
            }
            if let layout {
                result.schedules = layout.schedules(over: m.schedules) { id in
                    state.rules.contains { $0.scheduleID == id } || state.sections.contains { $0.scheduleID == id } || result.appGroups.contains { $0.scheduleID == id } || state.profiles.contains { $0.scheduleID == id }
                }
            }
            result.state = state
            result.hasOtherSections = state.sections.map(Self.archived) != m.ruleSeparators.map(Self.archived)
            return result
        }
    }

    private var seeds: ClosedRange<UInt64> { 100...(100 + (ProcessInfo.processInfo.environment["ENGF_UNDO_SEEDS"].flatMap(UInt64.init) ?? 20)) }

    @Test func randomStepsHaveOneResult() throws {
        var counts: [String: Int] = [:]
        for seed in seeds {
            let run = try LiveOrderComparisonTests.Run(seed: seed), m = run.model
            var undo = Undo()
            m.startRuleHistoryAnew()
            undo.history.observe(Undo.snapshot(m))
            func same(_ what: String) {
                #expect(undo.history.undoSummary == m.undoRuleTitle && undo.history.redoSummary == m.redoRuleTitle, "\(what)")
            }
            for _ in 0..<120 {
                m.unlockSettings()
                switch run.numbers.below(10) {
                case 0..<4:
                    m.changeRulesTogether {
                        run.step()
                        changeObjects(run) { undo.history.note(enabledGroups: $0) }
                    }
                    m.unlockSettings()
                    m.observeRuleChange()
                    undo.history.observe(Undo.snapshot(m)) { Undo.layout(m) }
                    same("edit")
                case 4:
                    let (enabled, layout) = (Undo.enabled(m), Undo.layout(m))
                    m.changeRulesTogether {
                        m.noteLayout { m.changeSetup([.add(Schedule(name: "Imported"), LiveSetup.Uses(rules: 0))], by: .app, isPart: true) }
                        for _ in 0..<3 { run.step(); m.unlockSettings() }
                        if run.numbers.below(4) == 0 { m.setTopToBottom(!m.isTopToBottom) }
                    }
                    undo.history.note(enabledGroups: enabled)
                    undo.history.note(layout: layout)
                    m.observeRuleChange()
                    undo.history.observe(Undo.snapshot(m)) { Undo.layout(m) }
                    same("import")
                    counts["import", default: 0] += 1
                case 5:
                    var block = run.rule()
                    block.action = .deny
                    block.isAutomaticBlock = true
                    if run.numbers.below(2) == 0 { block.lifetime = .forever }
                    if run.numbers.below(2) == 0 { block.groupID = Scanners.groupID }
                    m.changeRulesUnasked { m.rules.append(block) }
                    undo.history.absorb(Undo.snapshot(m), isSame: Undo.isSameBlock)
                    same("own block")
                default:
                    let isRedo = run.numbers.below(5) < 2
                    if run.numbers.below(3) == 0, let first = m.rules.first { m.liveSetup.countMatches([first.id: (3, run.now)]); m.rules[0].matchCount += 3; m.rules[0].lastMatchedAt = run.now }
                    let isAny = (isRedo ? m.redoRuleTitle : m.undoRuleTitle) != nil
                    guard isAny, let expected = undo.step(m, isRedo: isRedo) else { continue }
                    let name = isRedo ? "redo" : "undo"
                    if isRedo { m.redoRuleChange() } else { m.undoRuleChange() }
                    #expect(m.rules == expected.state.rules, "\(name)")
                    #expect(m.groups == expected.state.groups && m.profiles == expected.state.profiles, "\(name)")
                    #expect(m.hostGroups == expected.hostGroups && m.portGroups == expected.portGroups && m.appGroups == expected.appGroups && m.schedules == expected.schedules, "\(name)")
                    #expect(m.ruleSeparators.map(Undo.archived).map(Undo.section) == expected.state.sections.map(Undo.archived).map(Undo.section), "\(name)")
                    #expect(m.evaluationOrder == expected.state.order, "\(name)")
                    func started(from saved: [UUID]?) -> [UUID]? {
                        var state = expected.state
                        guard state.order == nil, saved != nil else { return saved }
                        state.saved = saved
                        state.turn(true)
                        return state.order
                    }
                    let (one, other) = (started(from: m.savedOrder), started(from: expected.state.saved))
                    if expected.hasOtherSections { #expect(one.map(Set.init) == other.map(Set.init), "\(name)") } else { #expect(one == other, "\(name)") }
                    undo.history.absorb(Undo.snapshot(m), isSame: Undo.isSameBlock)
                    same(name)
                    counts[name, default: 0] += 1
                }
            }
        }
        #expect(counts["undo", default: 0] > 200 && counts["redo", default: 0] > 80 && counts["import", default: 0] > 100, "\(counts)")
    }

    private func changeObjects(_ run: LiveOrderComparisonTests.Run, groupWent: ([UUID: Set<UUID>]) -> Void) {
        let m = run.model
        switch run.numbers.below(8) {
        case 0: m.changeSetup([.add(HostGroup(name: "L", entries: ["a.example"]), .init(rules: 0))], by: .app, isPart: true)
        case 1: m.changeSetup([.add(PortGroup(name: "P", entries: ["443"]), .init(rules: 0))], by: .app, isPart: true)
        case 2: m.changeSetup([.add(AppGroup(name: "A"), .init(rules: 0))], by: .app, isPart: true)
        case 3: if let list = m.hostGroups.first, m.rules.count > 1 { m.rules[1].condition.server = .group(list.id) }
        case 4: if let one = m.portGroups.first { m.changeSetup([.delete(.portGroups, one.id, .init(rules: 0))], by: .app, isPart: true) }
        case 5: if let group = m.groups.last, m.groups.count > 3 {
            let enabled = Undo.enabled(m)
            if m.deleteGroup(group.id) { groupWent(enabled) }
        }
        default: break
        }
    }
}
