import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rules of a restore by a program") struct RestoreRulesTests {
    private struct Steps: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = (state ^ (state >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    @MainActor private struct Maker {
        var random = Steps(state: 23)
        let ids = (1...6).map { UUID(uuidString: "00000000-0000-0000-0000-00000000000\($0)")! }

        mutating func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
        mutating func some<T>(_ values: [T]) -> [T] { values.filter { _ in Bool.random(using: &random) } }
        mutating func rarely<T>(_ value: T, else other: T) -> T { pick([value, other, other, other, other]) }

        mutating func rule(_ id: UUID) -> Rule {
            let condition = RuleCondition(app: pick([.any, .any, .group(ids[0]), .tag("one")]), server: pick([.any, .group(ids[0]), .host("a.example")]), port: pick([.any, .any, .group(ids[0]), .single(80)]))
            var rule = Rule(id: id, name: pick(["", "ż", "z\u{307}"]), action: pick([.allow, .deny, .deny, .ask]), condition: condition, isEnabled: pick([true, true, true, false]),
                            createdAt: Date(timeIntervalSince1970: pick([10, 10.5, 20])), lifetime: pick([.forever, .forever, .untilQuit, .until(Date(timeIntervalSince1970: 4_000_000_000 + pick([0, 0.4, 9])))]),
                            groupID: pick([ids[0], ids[1], ids[1], Scanners.groupID]), isPriority: rarely(true, else: false), isUnapproved: rarely(true, else: false),
                            scheduleID: rarely(ids[0], else: nil), scheduledAction: rarely(.deny, else: nil), machineID: pick([nil, nil, nil, "here", "there"]))
            (rule.isAutomaticBlock, rule.vpn, rule.routeVia) = (rarely(true, else: nil), rarely(.required, else: nil), rarely(.interface(name: "en0"), else: nil))
            rule.isManaged = rarely(rarely(true, else: false), else: false)
            return rule
        }

        mutating func setup() -> ReferenceControlSetup {
            let rules = some(ids).map { rule($0) }
            let groups = some([ids[0], ids[1], ids[1], Scanners.groupID]).map { RuleGroup(id: $0, name: "G", isEnabled: pick([true, true, false]), machineID: pick([nil, nil, "there"])) }
            let sections = some([0, 1, 2]).map { place in
                var section = RuleSeparator(id: ids[place], name: "S", color: .blue, members: Set(rarely(some(ids), else: [])))
                (section.groups, section.excluded) = (pick([nil, nil, Set(some([ids[0], ids[1], Scanners.groupID]))]), pick([nil, Set(some(ids))]))
                (section.isOff, section.automatic, section.scheduleID) = (pick([nil, false, true]), pick([nil, nil, .temporary, .unapproved]), rarely(ids[0], else: nil))
                return section
            }
            let ref = AppRef(name: "A", bundleID: pick(["a", "b"]))
            let objects = AppModel.ControlObjects(
                rules: rules, groups: groups, sections: sections,
                appGroups: some([0, 1]).map { AppGroup(id: ids[$0], name: pick(["A", "B"]), members: [ref], scheduleID: rarely(ids[0], else: nil), category: pick(["", "c"]), tags: some(["one", "two"])) },
                hostGroups: some([0]).map { HostGroup(id: ids[$0], name: pick(["A", "B"]), entries: pick([["a"], ["b"]])) },
                portGroups: some([0]).map { PortGroup(id: ids[$0], name: pick(["A", "B"]), entries: pick([["1"], ["2"]])) },
                schedules: some([0]).map { Schedule(id: ids[$0], name: pick(["A", "B"]), weekdays: Set(some([1, 2, 7]))) },
                blocklists: some([4, 5]).map { Blocklist(id: ids[$0], name: "L", source: .imported(path: "/l")) })
            let profile = pick([nil, Profile(name: "P", enabledGroupIDs: Set(some([ids[0], ids[1], Scanners.groupID])))])
            return ReferenceControlSetup(objects: objects, profile: profile, order: rarely(some(ids), else: nil))
        }

        mutating func changed(_ old: ReferenceControlSetup) -> ReferenceControlSetup {
            let new = setup()
            var result = old
            if rarely(true, else: false) { result.objects.groups = new.objects.groups }
            if rarely(true, else: false) { result.objects.sections = new.objects.sections }
            if rarely(true, else: false) { result.objects.appGroups = new.objects.appGroups }
            if rarely(true, else: false) { (result.objects.hostGroups, result.objects.portGroups) = (new.objects.hostGroups, new.objects.portGroups) }
            if rarely(true, else: false) { result.objects.schedules = new.objects.schedules }
            if rarely(true, else: false) { result.profile = new.profile }
            if rarely(true, else: false) { result.order = result.order.map { some($0) } }
            for place in result.objects.rules.indices {
                result.objects.rules[place].isManaged = false
                let other = rule(result.objects.rules[place].id)
                switch pick(Array(0..<20)) {
                case 0: result.objects.rules[place] = other
                case 1: result.objects.rules[place].action = other.action
                case 2: result.objects.rules[place].isEnabled = other.isEnabled
                case 3: result.objects.rules[place].createdAt = other.createdAt
                case 4: result.objects.rules[place].lifetime = other.lifetime
                case 5: result.objects.rules[place].name = other.name
                case 6: result.objects.rules[place].matchCount += 1
                default: break
                }
            }
            if rarely(true, else: false), !result.objects.rules.isEmpty { result.objects.rules.removeLast() }
            if rarely(true, else: false) { result.objects.rules.append(rule(UUID())) }
            return result
        }
    }

    @Test func theLibraryShowsWhatSwiftShowed() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.settings.ruleSyncID = "here"
        var maker = Maker(), seen = (shown: 0, lost: 0, same: 0, refused: 0)
        for round in 0..<6_000 {
            let mine = maker.setup()
            var theirs = maker.pick([true, true, true, false]) ? maker.changed(mine) : maker.setup()
            for place in theirs.objects.rules.indices { theirs.objects.rules[place].isManaged = false }
            let question = ControlRulesQuestion(here: "here", mine: .init(mine.objects, order: mine.order, profile: mine.profile), theirs: .init(theirs.objects, order: theirs.order, profile: theirs.profile))
            let expected = AppModel.referenceHasSameOrder(mine, theirs) ? RestoreDifference.RulesAnswer.rules(try model.referenceChangedRules(mine, theirs)) : .anotherOrder
            #expect(question.answer() == expected, "round \(round)")
            guard case .rules(let rules) = expected else { seen.refused += 1; continue }
            (seen.shown, seen.lost) = (seen.shown + rules.shown.count, seen.lost + rules.lost.count)
            seen.same += theirs.objects.rules.count - rules.shown.count
        }
        #expect(seen.shown > 1_000 && seen.lost > 1_000 && seen.same > 1_000 && seen.refused > 200, "\(seen)")
    }

    @Test func theGroupOfScannersIsTheOneTheLibraryKnows() throws {
        let deny = Rule(action: .deny, condition: RuleCondition(app: .any), lifetime: .untilQuit, groupID: Scanners.groupID)
        var temporary = RuleSeparator(name: "T", color: .blue)
        (temporary.automatic, temporary.isOff) = (.temporary, true)
        let objects = AppModel.ControlObjects(rules: [deny], groups: [RuleGroup(id: Scanners.groupID, name: "S")], sections: [], appGroups: [], hostGroups: [], portGroups: [], schedules: [], blocklists: [])
        var off = objects
        off.sections = [temporary]
        let question = ControlRulesQuestion(here: "", mine: .init(objects, order: nil, profile: nil), theirs: .init(off, order: nil, profile: nil))
        #expect(question.answer() == .rules(.init(shown: [], lost: [], blocking: 0, gone: 0)))
    }

    @Test func noAnswerIsNoDifference() {
        #expect(RestoreDifference.rules(Data("{".utf8)) == nil && RestoreDifference.rules(Data("{}".utf8)) == nil)
        #expect(RestoreDifference.fields(.rule, Data("{}".utf8), Data("[]".utf8)) == nil && RestoreDifference.fields(.rule, Data(), Data("{}".utf8)) == nil)
        #expect(RestoreFinding.found(Data("{}".utf8)) == nil)
    }
}
