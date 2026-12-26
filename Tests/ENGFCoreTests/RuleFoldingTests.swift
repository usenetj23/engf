import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule folding") struct RuleFoldingTests {
    private let group = UUID()
    private let curl = AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path)
    private let other = AppRef(name: "wget", path: "/opt/bin/wget", identifyBy: .path)

    private func rule(_ server: ServerMatcher, _ action: RuleAction = .allow, app: AppRef? = nil, port: PortMatcher = .single(443)) -> Rule {
        Rule(action: action, condition: RuleCondition(app: .app(app ?? curl), server: server, port: port, transport: .tcp), groupID: group)
    }

    private func folding(_ rules: [Rule], ordered: Bool = true, lists: [UUID] = [], order: [UUID]? = nil, groups: [HostGroup] = []) -> RuleFolding {
        RuleFolding(rules: rules, order: ordered ? order ?? rules.map(\.id) : nil, blocklists: Set(lists), hostGroups: groups)
    }

    @Test func rulesThatDifferOnlyInTheirServerBecomeOne() {
        let rules = [rule(.domain("a.com")), rule(.host("b.com")), rule(.cidr(CIDR("1.2.3.4")!)), rule(.domain("c.com"), app: other),
                     rule(.domain("d.com"), port: .single(80)), rule(.domain("e.com"), .deny)]
        #expect(folding(rules).folds() == [.init(keeper: rules[0].id, others: [rules[1].id, rules[2].id], entries: ["*.a.com", "b.com", CIDR("1.2.3.4")!.description])])
    }

    @Test func aDenyInBetweenKeepsApartOnlyWhatItIsAbout() {
        let rules = [rule(.domain("a.com")), rule(.host("x.b.com"), .deny), rule(.domain("b.com")), rule(.domain("c.com"))]
        #expect(folding(rules).folds() == [.init(keeper: rules[0].id, others: [rules[3].id], entries: ["*.a.com", "*.c.com"])])
        #expect(folding(rules, ordered: false).folds().first?.others.count == 2, "precedence ranks each entry by itself")
    }

    @Test func aBlocklistInBetweenKeepsApart() {
        let rules = [rule(.domain("a.com")), rule(.domain("b.com"))], list = UUID()
        #expect(folding(rules, lists: [list], order: [rules[0].id, list, rules[1].id]).folds().isEmpty)
        #expect(folding(rules, lists: [list], order: [list, rules[0].id, rules[1].id]).folds().count == 1)
    }

    @Test func whatSaysMoreThanItsConditionStaysAsItIs() {
        var named = rule(.domain("b.com")), priority = rule(.domain("c.com")), off = rule(.domain("d.com")), timed = rule(.domain("e.com"))
        named.name = "Mine"; priority.isPriority = true; off.isEnabled = false; timed.lifetime = .untilQuit
        #expect(folding([rule(.domain("a.com")), named, priority, off, timed, rule(.any)], ordered: false).folds().isEmpty)
    }

    @Test func aGroupOfTheUserIsNeverAddedTo() {
        let mine = HostGroup(name: "Mine", entries: ["a.com"])
        #expect(folding([rule(.group(mine.id)), rule(.domain("b.com"))], groups: [mine]).folds().isEmpty)
    }

    @Test func anAnswerJoinsTheListOnlyWhereItDecides() {
        let first = rule(.domain("a.com")), ask = Rule(action: .ask, condition: RuleCondition(direction: .both), groupID: group)
        let answer = rule(.domain("b.com"))
        #expect(folding([first, ask]).fold(taking: answer, decider: ask.id)?.entries == ["*.a.com", "*.b.com"])
        #expect(folding([ask, first]).fold(taking: answer, decider: ask.id) == nil, "the rule stands below what decides")
        #expect(folding([first, rule(.host("x.b.com"), .deny), ask]).fold(taking: answer, decider: ask.id) == nil, "it would hide the Deny")
    }

    @Test func whatIsSwitchedOffInBetweenKeepsApartToo() {
        var deny = rule(.host("x.b.com"), .deny)
        deny.isEnabled = false
        let rules = [rule(.domain("a.com")), deny, rule(.domain("b.com"))]
        #expect(folding(rules).folds().isEmpty, "switched on, the Deny must still come first")
        let answer = rule(.domain("b.com")), ask = Rule(action: .ask, condition: RuleCondition(direction: .both), groupID: group)
        #expect(folding([rules[0], deny, ask]).fold(taking: answer, decider: ask.id) == nil)
    }

    @Test func aDenyForAnApplicationMayCoverAToolOfAnotherTeam() {
        let app = AppRef(name: "App", bundleID: "com.example.app", teamID: "AAAAAAAAAA", path: "/Applications/App.app", identifyBy: .signature)
        let tool = AppRef(name: "tool", bundleID: "org.other.tool", teamID: "BBBBBBBBBB", path: "/Applications/App.app/Contents/MacOS/tool", identifyBy: .signature)
        let rules = [rule(.domain("a.com"), app: tool), rule(.domain("b.com"), .deny, app: app), rule(.domain("b.com"), app: tool)]
        #expect(folding(rules).folds().isEmpty)
        let allowed = [rule(.domain("a.com"), app: tool), rule(.domain("b.com"), app: app), rule(.domain("b.com"), app: tool)]
        #expect(folding(allowed).folds().count == 1)
    }

    @Test func aListAnotherRuleUsesIsNotReplaced() {
        let keeper = rule(.host("c.com")), list = HostGroup(id: keeper.id, name: "Servers", entries: ["a.com", "b.com"])
        let copy = rule(.group(keeper.id), .deny)
        #expect(folding([keeper, copy, rule(.host("d.com"))], ordered: false, groups: [list]).folds().allSatisfy { $0.keeper != keeper.id })
        #expect(folding([keeper, copy], ordered: false, groups: [list]).fold(taking: rule(.host("d.com")), decider: nil) == nil)
    }

    @Test func aListStandsInAnOrderOnlyStricter() {
        var deny = rule(.any, .deny), allow = rule(.any)
        (deny.condition.server, allow.condition.server) = (.group(deny.id), .group(allow.id))
        let lists = [deny, allow].map { HostGroup(id: $0.id, name: "Servers", entries: ["*.y.com", "evil.x.com"]) }
        #expect(RuleFolding.standingForItsList(deny, in: lists).condition.server == .host("evil.x.com"))
        #expect(RuleFolding.standingForItsList(allow, in: lists).condition.server == .domain("y.com"))
    }

    @Test func knowsWhatWentIntoAList() {
        var keeper = rule(.any), other = rule(.any)
        (keeper.condition.server, other.condition.server) = (.group(keeper.id), .group(other.id))
        let mine = [HostGroup(id: keeper.id, name: "Servers", entries: ["*.a.com", "*.b.com"])]
        let holds = { (rule: Rule, entries: [String]) in
            RuleFolding.holds(rule, listedIn: [HostGroup(id: other.id, name: "Servers", entries: entries)], keeper, in: mine)
        }
        #expect(holds(rule(.domain("b.com")), []) && !holds(rule(.domain("c.com")), []) && !holds(rule(.domain("b.com"), .deny), []))
        #expect(holds(other, ["*.b.com"]) && !holds(other, ["*.b.com", "c.com"]) && !holds(other, []))
    }

    @Test func rulesAndListsAreSavedTogetherOrNotAtAll() async throws {
        let store = try Store(location: .memory), keeper = rule(.host("a.com")), gone = rule(.host("b.com"))
        try await store.save(groups: [RuleGroup(id: group, name: "Mine")])
        try await store.save(rules: [keeper, gone])
        try await store.save(rules: [keeper], deleting: [gone.id], settings: [StoreKey.hostGroups: "[]"])
        #expect(try await store.setting(StoreKey.hostGroups) == "[]")
        #expect(try await store.loadSnapshot(connectionsSince: .distantPast).rules.map(\.id) == [keeper.id])
    }
}
