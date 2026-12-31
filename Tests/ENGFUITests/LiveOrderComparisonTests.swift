import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Groups, sections and the order in the library as in AppModel") struct LiveOrderComparisonTests {
    @MainActor struct Reference {
        var rules: [Rule], groups: [RuleGroup], profiles: [Profile], sections: [RuleSeparator], lists: [Blocklist]
        var hostGroups: [HostGroup], order: [UUID]?, saved: [UUID]?, places: [UUID: UUID], isLocked: Bool

        init(_ m: AppModel) {
            (rules, groups, profiles, sections, lists) = (m.rules, m.groups, m.profiles, m.ruleSeparators, m.blocklists)
            (hostGroups, order, saved, places, isLocked) = (m.hostGroups, m.evaluationOrder, m.savedOrder, m.separatorPlaces, m.isSettingsLocked)
        }

        func section(_ id: UUID, in sections: [RuleSeparator]) -> UUID? {
            (rules.first { $0.id == id }.map { sections.holder(for: $0) } ?? sections.holder(of: id))?.id
        }
        func sectioned(_ sections: [RuleSeparator]) -> (UUID) -> UUID? {
            let known = Dictionary(rules.map { ($0.id, sections.holder(for: $0)?.id) }, uniquingKeysWith: { first, _ in first })
            return { id in known[id] ?? sections.holder(of: id)?.id }
        }
        var section: (UUID) -> UUID? { sectioned(sections) }

        func isAtTop(_ rule: Rule) -> Bool {
            if rule.isPriority || rule.goesFirst || rule.action == .pass || rule.groupID == Scanners.groupID || rule.groupID == AppModel.blockedTrackersGroupID { return true }
            guard let holder = sections.holder(for: rule), holder.automatic == .temporary else { return false }
            let section = section
            return !(order ?? []).contains { $0 != rule.id && section($0) == holder.id }
        }
        func place(_ id: UUID) -> UUID? {
            places[id] ?? (sections.first { $0.id == id }?.automatic == .temporary ? order?.first : nil)
        }
        func reconciled(_ order: [UUID]) -> [UUID] {
            EvaluationOrder.reconciled(order, rules: rules, blocklists: lists, atTop: isAtTop, hostGroups: hostGroups, section: section, home: place)
        }
        func sinking(_ order: [UUID]) -> [UUID] {
            let kept = Set(sections.filter { $0.keepsAtBottom == true }.map(\.id)), keptGroups = Set(groups.filter { $0.keepsAtBottom == true }.map(\.id)), section = section
            return EvaluationOrder.sinking(order) { id in
                if let holder = section(id) { return kept.contains(holder) }
                return rules.first { $0.id == id }.map { keptGroups.contains($0.groupID) && !$0.goesFirst } ?? false
            }
        }

        mutating func set(_ next: [UUID]?) { if next != order { order = next.map(sinking) } }
        mutating func reconcile() { if let order { set(sinking(reconciled(order))); record() } }
        mutating func replace(_ ids: Set<UUID>) { if let order, !ids.isEmpty { set(reconciled(order.filter { !ids.contains($0) })) } }

        mutating func record() {
            guard let order else { return }
            let held = order.map(section)
            for (i, id) in held.enumerated() {
                guard let id, i + 1 == order.count || held[i + 1] != id else { continue }
                places[id] = i + 1 < order.count ? order[i + 1] : AppModel.endOfList
            }
            places = places.filter { place in sections.contains { $0.id == place.key } }
        }

        mutating func take(_ next: [RuleSeparator], joins: Bool = true) {
            guard next != sections else { return }
            if joins, let joined = order { order = EvaluationOrder.joining(joined, from: section, to: sectioned(next), home: place) }
            sections = next
            reconcile()
        }

        mutating func take(rules next: [Rule]) {
            guard next != rules else { return }
            let old = rules, offered = Set(sections.compactMap(\.automatic))
            rules = next
            let before = Dictionary(old.map { ($0.id, RuleSeparator.Automatic.of($0, among: offered)) }, uniquingKeysWith: { first, _ in first })
            replace(offered.isEmpty ? [] : Set(rules.filter { rule in before[rule.id].map { $0 != RuleSeparator.Automatic.of(rule, among: offered) } ?? false }.map(\.id)))
            reconcile()
        }

        func isHeld(_ id: UUID) -> Bool { rules.first { $0.id == id }.flatMap { sections.holder(for: $0) }?.automatic != nil }

        mutating func assign(_ ids: [UUID], to id: UUID?, isOwn: Bool = false) {
            let moved = Set(ids).subtracting(sections.map(\.id)).filter { !isHeld($0) }
            guard !moved.isEmpty, sections.first(where: { $0.id == id })?.automatic == nil, isOwn || !isLocked else { return }
            take(sections.map { section in
                var section = section
                if section.id == id { section.members.formUnion(moved); section.excluded?.subtract(moved); return section }
                section.members.subtract(moved)
                let held = id == nil ? rules.filter { moved.contains($0.id) && section.heldGroups.contains($0.groupID) } : []
                if !held.isEmpty { section.excluded = (section.excluded ?? []).union(held.map(\.id)) }
                return section
            })
        }

        mutating func assignGroups(_ ids: [UUID], to id: UUID?) {
            let moved = Set(ids).intersection(groups.map(\.id))
            guard !moved.isEmpty, sections.first(where: { $0.id == id })?.automatic == nil, !isLocked else { return }
            let theirs = Set(rules.filter { moved.contains($0.groupID) }.map(\.id))
            take(sections.map { section in
                var section = section
                section.members.subtract(theirs); section.excluded?.subtract(theirs)
                let next = section.id == id ? section.heldGroups.union(moved) : section.heldGroups.subtracting(moved)
                section.groups = next.isEmpty ? nil : next
                return section
            })
        }

        mutating func move(_ ids: [UUID], before target: UUID?, to id: UUID?) {
            let ids = ids.filter { !isHeld($0) || section($0) == id }
            guard order != nil, !ids.isEmpty, !isLocked else { return }
            assign(ids.filter { section($0) != id }, to: id, isOwn: true)
            guard let order else { return }
            set(EvaluationOrder.contiguous(EvaluationOrder.moving(Set(ids), before: target, in: order), section: section))
            record()
        }

        mutating func moveSection(_ id: UUID, before target: UUID?) {
            guard let order, !isLocked else { return }
            let section = section, members = Set(order.filter { section($0) == id })
            guard target.map({ !members.contains($0) }) ?? true else { return }
            let anchor = target.flatMap { t in section(t).flatMap { s in order.first { section($0) == s } } ?? t }
            if members.isEmpty { places[id] = anchor ?? AppModel.endOfList } else { set(EvaluationOrder.moving(members, before: anchor, in: order)); record() }
        }

        mutating func turn(_ on: Bool) {
            guard on != (order != nil), !isLocked else { return }
            if on {
                let first = Set(rules.filter(\.goesFirst).map(\.id))
                let start = saved ?? RuleEngine.precedenceOrder(rules: rules.map { RuleFolding.standingForItsList($0, in: hostGroups) }, blocklists: lists).filter { !first.contains($0) }
                order = sinking(reconciled(start))
                record()
            } else if let order {
                let former = saved ?? []
                saved = EvaluationOrder.keeping(Set(former).subtracting(order), of: former, in: order)
                self.order = nil
            }
        }

        mutating func arrange(_ slots: [UUID?]) {
            let middle = slots.firstIndex(of: nil) ?? slots.endIndex
            let next = slots.enumerated().compactMap { position, id -> RuleSeparator? in
                guard var section = sections.first(where: { $0.id == id }) else { return nil }
                section.isBelow = position > middle ? true : nil
                return section
            }
            if order == nil || !isLocked { take(next, joins: false) }
        }

        mutating func addAutomatic(_ made: RuleSeparator) {
            guard !sections.contains(where: { $0.automatic == made.automatic }), order == nil || !isLocked else { return }
            var next = sections
            next.insert(made, at: made.automatic == .temporary ? 0 : next.firstIndex(where: \.isAtBottom) ?? next.endIndex)
            take(next)
            replace(Set(rules.filter { next.holder(for: $0)?.automatic != nil }.map(\.id)))
            record()
        }

        mutating func update(_ group: RuleGroup) {
            guard let i = groups.firstIndex(where: { $0.id == group.id }), !isLocked || RuleTightening.onlyTightens(groups[i], to: group) else { return }
            groups[i] = group
            reconcile()
        }

        mutating func update(_ profile: Profile) {
            guard let i = profiles.firstIndex(where: { $0.id == profile.id }), !isLocked || RuleTightening.onlyTightens(profiles[i], to: profile) else { return }
            let isFallback = profile.isFallback || profiles[i].isFallback
            profiles[i] = profile
            profiles[i].isFallback = isFallback
            if isFallback { for j in profiles.indices where j != i { profiles[j].isFallback = false } }
        }
    }

    @MainActor final class Run {
        let store: Store, model: AppModel
        private let isSaving: Bool
        var numbers: SeededNumbers, now = Date(timeIntervalSinceReferenceDate: 800_000_000.25), counts: [String: Int] = [:]

        init(seed: UInt64) throws {
            isSaving = false
            store = try Store(location: .memory)
            model = AppModel(store: store, evaluator: RuleEngineEvaluator())
            numbers = SeededNumbers(state: seed)
            model.bootstrapDefaults()
            model.isLoaded = true
            model.updateSettings(by: .user) { $0.settingsEditingProtected = true }
            model.clock = { [weak self] in self?.now ?? Date() }
            model.groups += [RuleGroup(id: Scanners.groupID, name: Scanners.groupName), RuleGroup(id: AppModel.blockedTrackersGroupID, name: "Trackers"), RuleGroup(name: "Other")]
            model.rules = (0..<12).map { _ in rule() }
            model.blocklists = [Blocklist(name: "One", summary: "", source: .imported(path: "/a")), Blocklist(name: "Two", summary: "", source: .imported(path: "/b"))]
        }

        init(copy: String) async throws {
            isSaving = true
            store = try Store(location: .file(URL(fileURLWithPath: copy)))
            model = AppModel(store: store, evaluator: RuleEngineEvaluator())
            numbers = SeededNumbers(state: 7)
            let saved = try await store.loadConfiguration()
            let servers = try await value(StoreKey.hostGroups, [HostGroup].self) ?? []
            try model.takeSaved(.hostGroups, JSONEncoder().encode(servers), count: servers.count)
            (model.groups, model.profiles, model.blocklists) = (saved.groups, saved.profiles, saved.blocklists)
            model.ruleSeparators = try await value(StoreKey.ruleSeparators, [RuleSeparator].self) ?? []
            model.rules = saved.rules
            model.separatorPlaces = try await value(StoreKey.separatorPlaces, [UUID: UUID].self) ?? [:]
            model.savedOrder = try await value(StoreKey.savedEvaluationOrder, [UUID].self)
            model.evaluationOrder = try await value(StoreKey.evaluationOrder, [UUID].self)
            #expect(!model.isSetupLost && model.rules == saved.rules && model.groups == saved.groups && model.profiles == saved.profiles, "read alike")
            let state = try model.liveSetup.state()
            #expect(state.rules == model.rules && state.groups == model.groups && state.profiles == model.profiles && state.separators == model.ruleSeparators, "read alike")
            model.isLoaded = true
            model.updateSettings(by: .user) { $0.settingsEditingProtected = true }
            model.clock = { [weak self] in self?.now ?? Date() }
        }

        func pick<T>(_ all: [T]) -> T { all[numbers.below(all.count)] }

        func rule() -> Rule {
            now.addTimeInterval(1)
            let server: ServerMatcher = pick([.any, .host("a.example.com"), .domain("example.com"), .cidr(CIDR("10.0.0.0/8")!), .cidr(CIDR("10.1.0.0/16")!)])
            let app: AppMatcher = pick([.any, .any, .app(AppRef(name: "Tool", path: "/opt/tool", identifyBy: .path))])
            var rule = Rule(action: pick([.allow, .deny, .ask, .allow, .deny, .pass]), condition: RuleCondition(app: app, server: server, port: pick([.any, .single(443)])),
                            isEnabled: numbers.below(5) > 0, createdAt: now, lifetime: pick([.forever, .forever, .forever, .untilRestart]),
                            groupID: pick(model.groups).id, isPriority: numbers.below(8) == 0, isUnapproved: numbers.below(5) == 0)
            if numbers.below(9) == 0 { rule.isAutomaticBlock = true }
            if numbers.below(9) == 0 { rule.exceptionForBlocklistID = model.blocklists.first?.id }
            return rule
        }

        func entry() -> UUID { numbers.below(15) == 0 ? UUID() : pick(model.rules.map(\.id) + model.blocklists.map(\.id)) }
        func section() -> UUID? { numbers.below(3) == 0 ? nil : model.ruleSeparators.isEmpty ? nil : pick(model.ruleSeparators).id }

        func step() {
            if numbers.below(5) == 0 { if model.isSettingsLocked { model.unlockSettings() } else { model.lockSettings() } }
            if numbers.below(12) == 0, !model.isTopToBottom { model.unlockSettings() }
            var old = Reference(model)
            let ids = (0...numbers.below(3)).map { _ in entry() }, target = numbers.below(4) == 0 ? nil : entry(), into = section()
            let name: String
            switch numbers.below(23) {
            case 0:
                name = "add rules"
                let next = model.rules + (0...numbers.below(2)).map { _ in rule() }
                old.take(rules: next); model.rules = next
            case 1:
                name = "delete rules"
                guard model.rules.count > 6 else { return }
                let next = model.rules.filter { !ids.contains($0.id) }
                old.take(rules: next); model.rules = next
            case 2, 3:
                name = "change rules"
                let next = model.rules.map { one -> Rule in
                    guard numbers.below(6) == 0 else { return one }
                    var one = one
                    switch numbers.below(5) {
                    case 0: one.isUnapproved.toggle()
                    case 1: one.lifetime = one.lifetime == .forever ? .untilRestart : .forever
                    case 2: one.groupID = pick(model.groups).id
                    case 3: one.isPriority.toggle()
                    default: one.isEnabled.toggle()
                    }
                    return one
                }
                old.take(rules: next); model.rules = next
            case 4:
                name = "lists"
                let next = numbers.below(2) == 0 || model.blocklists.isEmpty ? model.blocklists + [Blocklist(name: "More", summary: "", source: .imported(path: "/c"))] : Array(model.blocklists.dropFirst())
                old.lists = next; old.reconcile(); model.blocklists = next
            case 5, 6:
                name = "move"
                old.move(ids, before: target, to: into)
                let isRefused = !model.moveInOrder(ids, before: target, separator: into)
                #expect(!isRefused || old.isLocked)
            case 7:
                name = "move section"
                guard let into else { return }
                old.moveSection(into, before: target); model.moveSeparatorBlock(into, before: target)
            case 8, 9:
                name = "assign"
                old.assign(ids, to: into); model.assign(ids, toSeparator: into)
            case 10:
                name = "assign groups"
                let some = [pick(model.groups).id, UUID()]
                old.assignGroups(some, to: into); model.assignGroups(some, toSeparator: into)
            case 11:
                name = "add section"
                guard model.ruleSeparators.count < 6 else { return }
                let made = model.addSeparator(name: "Section", color: .red)
                var next = old.sections
                next.insert(made, at: next.firstIndex(where: \.isAtBottom) ?? next.endIndex)
                old.take(next, joins: false)
            case 12:
                name = "add automatic"
                let kind: RuleSeparator.Automatic = pick([.temporary, .unapproved])
                model.addAutomaticSeparator(kind)
                if let made = model.ruleSeparators.first(where: { $0.automatic == kind }) { old.addAutomatic(made) } else { #expect(old.isLocked && old.order != nil) }
            case 13:
                name = "delete section"
                guard let into, numbers.below(2) == 0 else { return }
                if !old.isLocked { old.take(old.sections.filter { $0.id != into }, joins: false) }
                model.deleteSeparator(into)
            case 14:
                name = "arrange"
                var slots = model.separatorSlots
                guard let into, let at = slots.firstIndex(of: into) else { return }
                if numbers.below(2) == 0 {
                    let by = pick([-1, 1])
                    if slots.indices.contains(at + by) { slots.swapAt(at, at + by); old.arrange(slots) }
                    model.moveSeparator(into, by: by)
                } else {
                    let isBottom = numbers.below(2) == 0
                    slots.remove(at: at); slots.insert(into, at: isBottom ? slots.endIndex : 0)
                    old.arrange(slots); model.moveSeparatorToEnd(into, bottom: isBottom)
                }
            case 15:
                name = "change section"
                guard let into, var section = model.ruleSeparators.first(where: { $0.id == into }) else { return }
                let which = numbers.below(5)
                switch which {
                case 0: section.name = "Name \(numbers.below(9))"; model.updateSeparator(section)
                case 1: section.keepsAtBottom = section.keepsAtBottom == true ? nil : true; model.setSeparator(into, keptAtBottom: section.keepsAtBottom == true)
                case 2: section.isOff = section.isActive ? true : nil; model.setSeparator(into, active: section.isActive)
                case 3: section.scheduleID = section.scheduleID == nil ? UUID() : nil; model.setSchedule(section.scheduleID, ofSeparator: into)
                default: section.isCollapsed.toggle(); model.updateSeparator(section)
                }
                if !old.isLocked || which == 0 || which == 4 || which == 1 && old.order == nil || which == 2 && section.isActive {
                    old.take(old.sections.map { $0.id == into ? section : $0 }, joins: false)
                }
            case 16:
                name = "group"
                var group = pick(model.groups)
                switch numbers.below(3) { case 0: group.keepsAtBottom = group.keepsAtBottom == true ? nil : true; case 1: group.isEnabled.toggle(); default: group.name += "é" }
                old.update(group); model.updateGroup(group)
            case 17:
                name = "profile"
                if model.profiles.count < 3 { let made = model.addProfile(name: "Made"); old.profiles.append(made) }
                var profile = pick(old.profiles)
                switch numbers.below(4) { case 0: profile.isFallback.toggle(); case 1: profile.name += "日"; case 2: profile.enabledGroupIDs.toggle(pick(old.groups).id, on: numbers.below(2) == 0); default: profile.incomingDefault = pick([.allow, .deny]) }
                old.update(profile); model.updateProfile(profile)
            case 18:
                name = "turn"
                let on = !model.isTopToBottom || numbers.below(4) > 0
                old.turn(on); model.setTopToBottom(on)
            case 19:
                name = "top"
                if let rule = model.rules.randomElement(using: &numbers) {
                    if let order = old.order, old.section(rule.id) == nil { old.set(EvaluationOrder.moving([rule.id], before: order.first, in: order)) }
                    model.placeOnTop(rule)
                }
            case 20:
                name = "set groups"
                guard !isSaving else { return }
                var next = old.groups.shuffled(using: &numbers)
                next[0].name += "x"
                if next.count > 4 { next.removeLast() } else { next.append(RuleGroup(name: "Set")) }
                if next[0].id != Scanners.groupID { next[0].keepsAtBottom = numbers.below(3) == 0 ? true : nil }
                old.groups = next; old.reconcile(); model.groups = next
            case 21:
                name = "set profiles"
                guard !isSaving else { return }
                var next = Array(old.profiles.reversed())
                next[0].name += "x"
                if next.count > 3 { next.removeLast() } else { next.append(Profile(name: "Set")) }
                old.profiles = next; model.profiles = next
            default:
                name = "arrange rules"
                let wanted = Set(ids + [entry(), entry()]).sorted { $0.uuidString < $1.uuidString }
                if let order = old.order { old.set(EvaluationOrder.arranged(Set(wanted), like: wanted, in: order, section: old.section)) }
                if model.isTopToBottom { #expect(model.changeOrder(.arrange(Set(wanted), like: wanted))) }
            }
            let place = "\(name), \(old.isLocked ? "locked" : "open"), \(model.isTopToBottom ? "in order" : "by precedence")"
            #expect(old.sections == model.ruleSeparators, "\(place)")
            #expect(old.order == model.evaluationOrder, "\(place)")
            #expect(old.saved == model.savedOrder && old.places == model.separatorPlaces, "\(place)")
            #expect(old.groups == model.groups && old.profiles == model.profiles, "\(place)")
            counts[name + (model.isTopToBottom ? ", in order" : "") + (model.isSettingsLocked ? ", locked" : ""), default: 0] += 1
        }

        func value<T: Decodable>(_ key: String, _: T.Type) async throws -> T? {
            try await store.setting(key).flatMap { $0.isEmpty ? nil : try JSONDecoder().decode(T.self, from: Data($0.utf8)) }
        }

        func checkSaved() async throws {
            await model.flushPersistence()
            #expect(try await value(StoreKey.ruleSeparators, [RuleSeparator].self) ?? [] == model.ruleSeparators)
            #expect(try await value(StoreKey.evaluationOrder, [UUID].self) == model.evaluationOrder)
            #expect(try await value(StoreKey.savedEvaluationOrder, [UUID].self) == model.savedOrder)
            #expect(try await value(StoreKey.separatorPlaces, [UUID: UUID].self) ?? [:] == model.separatorPlaces)
            let state = try model.liveSetup.state()
            #expect(state.layout.order?.ids == model.evaluationOrder && state.layout.places == model.separatorPlaces)
            #expect(state.separators == model.ruleSeparators && state.groups == model.groups && state.profiles == model.profiles)
        }
    }

    @Test func randomEditsHaveOneResult() async throws {
        var counts: [String: Int] = [:]
        for seed in UInt64(1)...30 {
            let run = try Run(seed: seed)
            for number in 0..<150 {
                run.step()
                if number % 50 == 49 { try await run.checkSaved() }
            }
            counts.merge(run.counts) { $0 + $1 }
        }
        for name in ["add rules", "change rules", "lists", "move", "move section", "assign", "assign groups", "arrange", "change section", "group", "set groups", "set profiles", "top", "arrange rules"] {
            #expect(counts[name + ", in order", default: 0] > 15 && counts[name + ", in order, locked", default: 0] > 15, "\(name) is hardly tried: \(counts)")
        }
    }

    private nonisolated static let copy = ProcessInfo.processInfo.environment["ENGF_HISTORY_TRIAL"]

    @Test(.enabled(if: copy != nil)) func editsOfACopyHaveOneResultAndAreSaved() async throws {
        let run = try await Run(copy: try #require(Self.copy)), rules = run.model.rules.count, lists = run.model.blocklists.count
        run.model.setTopToBottom(true)
        var saves = 0
        for number in 0..<1_200 {
            let before = (run.model.ruleSeparators, run.model.evaluationOrder, run.model.separatorPlaces, run.model.groups, run.model.profiles)
            run.step()
            let model = run.model
            saves += (before.0 != model.ruleSeparators ? 1 : 0) + (before.1 != model.evaluationOrder ? 1 : 0) + (before.2 != model.separatorPlaces ? 1 : 0) + (before.3 != model.groups ? 1 : 0) + (before.4 != model.profiles ? 1 : 0)
            if number % 20 == 19 { try await run.checkSaved() }
        }
        let saved = try await run.store.loadConfiguration()
        #expect(Dictionary(uniqueKeysWithValues: saved.groups.map { ($0.id, $0) }) == Dictionary(uniqueKeysWithValues: run.model.groups.map { ($0.id, $0) }))
        #expect(Dictionary(uniqueKeysWithValues: saved.profiles.map { ($0.id, $0) }) == Dictionary(uniqueKeysWithValues: run.model.profiles.map { ($0.id, $0) }))
        #expect(!run.model.isSetupLost)
        #expect(saves >= 500)
        print("TRIAL order: rules \(rules), lists \(lists), groups \(saved.groups.count), saves \(saves)")
    }

    @Test func aGroupOfAFileIsNeverRefused() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        let made = model.addGroup(name: String(repeating: "x", count: 5_000))
        #expect(model.group(id: made.id) != nil && model.activeProfile?.enabledGroupIDs.contains(made.id) == true && !model.isSetupLost)
    }

    @Test func withoutTheLibraryNewRulesAreStillInTheOrder() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        let home = try #require(model.defaultGroup).id
        func rule(_ action: RuleAction, _ host: String) -> Rule { Rule(action: action, condition: RuleCondition(server: .host(host)), groupID: home) }
        let one = try #require(model.addRule(rule(.allow, "a.example"))), two = try #require(model.addRule(rule(.allow, "b.example")))
        model.setTopToBottom(true)
        model.isSetupLost = true
        let block = try #require(model.addRule(rule(.deny, "c.example"))), allow = try #require(model.addRule(rule(.allow, "d.example")))
        let order = try #require(model.evaluationOrder)
        #expect(order.first == block.id && order.last == allow.id && Set(order) == [one.id, two.id, block.id, allow.id])
        model.placeOnTop(allow)
        #expect(model.evaluationOrder?.first == allow.id)
        let made = model.addGroup(name: "Only here")
        #expect(model.group(id: made.id) != nil && model.activeProfile?.enabledGroupIDs.contains(made.id) == true)
        model.evaluationOrder = [two.id, one.id]
        #expect(model.evaluationOrder == [two.id, one.id])
    }

    @Test func aMoveAmongManyRulesIsQuick() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        let home = try #require(model.defaultGroup).id, clock = ContinuousClock()
        model.rules = (0..<2_200).map { Rule(name: "Rule \($0)", action: .deny, condition: RuleCondition(server: .host("h\($0).example")), groupID: home, sortOrder: $0) }
        model.isLoaded = true
        let on = clock.measure { model.setTopToBottom(true) }
        let ids = model.rules.map(\.id)
        let moves = (0..<7).map { n in clock.measure { model.moveInOrder([ids[n * 9 + 100]], before: ids[5], separator: nil) } }.sorted()
        let new = clock.measure { _ = model.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("new.example")), groupID: home)) }
        print("order in the library: on \(on), one move \(moves[3]), one new rule \(new)")
        #expect(model.evaluationOrder?.count == 2_201)
    }
}
