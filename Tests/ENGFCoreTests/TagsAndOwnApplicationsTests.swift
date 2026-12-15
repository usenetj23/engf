import Foundation
import Testing
@testable import ENGFCore


@Suite("RuleEngine tags and own applications") struct RuleEngineTagsTests {
    typealias F = Fx

    static func engine(_ rules: [Rule], appGroups: [AppGroup] = [], hostGroups: [HostGroup] = [], schedules: [Schedule] = []) -> RuleEngine {
        var c = RuleEngine.Configuration(rules: rules, groups: [F.group], appGroups: appGroups, mode: .silentAllow, hostGroups: hostGroups)
        c.schedules = schedules
        return RuleEngine(c)
    }

    @Test func aTagCoversEveryProgramOfEveryGroupThatCarriesIt() {
        let chat = AppGroup(name: "Chat", members: [F.slack.ref()], tags: ["Social"])
        let browsers = AppGroup(name: "Browsers", members: [F.safari.ref()], tags: ["social", "web"])
        let tools = AppGroup(name: "Tools", members: [F.node.ref()], tags: ["dev"])
        let engine = Self.engine([F.rule(.deny, app: .tag("social"))], appGroups: [chat, browsers, tools])
        #expect(engine.evaluate(F.req(F.slack), now: F.t0).action == .deny)
        #expect(engine.evaluate(F.req(F.safari), now: F.t0).action == .deny)
        #expect(engine.evaluate(F.req(F.node), now: F.t0).action == .allow)
    }

    @Test func theResultDoesNotDependOnTheOrderOfGroupsOrTags() {
        let a = AppGroup(name: "A", members: [F.slack.ref()], tags: ["x", "y"])
        let b = AppGroup(name: "B", members: [F.safari.ref()], tags: ["y", "x"])
        let rule = F.rule(.deny, app: .tag("y"))
        let one = Self.engine([rule], appGroups: [a, b])
        let two = Self.engine([rule], appGroups: [b, a])
        for app in [F.slack, F.safari, F.node] {
            #expect(one.evaluate(F.req(app), now: F.t0) == two.evaluate(F.req(app), now: F.t0))
        }
    }

    @Test func aTagNoGroupCarriesMatchesNothing() {
        let group = AppGroup(name: "Chat", members: [F.slack.ref()], tags: ["social"])
        #expect(Self.engine([F.rule(.deny, app: .tag("other"))], appGroups: [group]).evaluate(F.req(F.slack), now: F.t0).action == .allow)
        #expect(Self.engine([F.rule(.deny, app: .tag("social"))]).evaluate(F.req(F.slack), now: F.t0).action == .allow)
    }

    @Test func tagsAreComparedNormalized() {
        #expect(AppGroup.normalizedTag("  Social   Media ") == "social media")
        let group = AppGroup(name: "G", members: [F.slack.ref()], tags: [" Social Media", "social  media", ""])
        #expect(group.tags == ["social media"])
        #expect(Self.engine([F.rule(.deny, app: .tag("social media"))], appGroups: [group]).evaluate(F.req(F.slack), now: F.t0).action == .deny)
    }

    @Test func aTagRankedLikeAnApplicationGroupLosesToASpecificApp() {
        let group = AppGroup(name: "Chat", members: [F.slack.ref()], tags: ["social"])
        let deny = F.rule(.deny, app: .tag("social"), server: .domain("slack.com"))
        let allowApp = F.rule(.allow, app: .app(F.slack.ref()), server: .domain("slack.com"))
        let engine = Self.engine([deny, allowApp], appGroups: [group])
        #expect(engine.evaluate(F.req(F.slack), now: F.t0).action == .allow)
        let anyApp = F.rule(.allow, server: .domain("slack.com"))
        #expect(Self.engine([deny, anyApp], appGroups: [group]).evaluate(F.req(F.slack), now: F.t0).action == .deny)
        let byGroup = F.rule(.allow, app: .group(group.id), server: .domain("slack.com"))
        #expect(Self.engine([deny, byGroup], appGroups: [group]).evaluate(F.req(F.slack), now: F.t0).action == .deny)
        #expect(deny.condition.specificity.appRank == byGroup.condition.specificity.appRank)
    }

    @Test func aGroupCountsForTheTagOnlyWhileItsScheduleIsOpen() {
        let closed = Schedule(name: "Never today", weekdays: [], windows: [.init(start: 20 * 60, end: 21 * 60)])
        let at = Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 8, hour: 12, minute: 0))!
        var scheduled = AppGroup(name: "Chat", members: [F.slack.ref()], scheduleID: closed.id, tags: ["social"])
        let always = AppGroup(name: "Web", members: [F.safari.ref()], tags: ["social"])
        let engine = Self.engine([F.rule(.deny, app: .tag("social"))], appGroups: [scheduled, always], schedules: [closed])
        #expect(engine.evaluate(F.req(F.slack), now: at).action == .allow)
        #expect(engine.evaluate(F.req(F.safari), now: at).action == .deny)
        scheduled.scheduleID = nil
        #expect(Self.engine([F.rule(.deny, app: .tag("social"))], appGroups: [scheduled, always], schedules: [closed]).evaluate(F.req(F.slack), now: at).action == .deny)
    }

    @Test func aTagRuleRoundTripsAndOldGroupsDecode() throws {
        let rule = F.rule(.deny, app: .tag("social"))
        let back = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule))
        #expect(back.condition.app == .tag("social"))
        let old = Data(#"{"id":"\#(UUID().uuidString)","name":"Old","members":[]}"#.utf8)
        let group = try JSONDecoder().decode(AppGroup.self, from: old)
        #expect(group.tags.isEmpty && group.category.isEmpty)
        let tagged = AppGroup(name: "T", category: " Dev ", tags: ["a"])
        let again = try JSONDecoder().decode(AppGroup.self, from: JSONEncoder().encode(tagged))
        #expect(again == tagged && again.category == "Dev")
    }


    static let voip = HostGroup(name: "Voice", entries: ["*.voice.example", "sip.example.org"], kind: .application, ports: ["5060-5061/udp", "443"])

    @Test func anOwnApplicationNeedsTheServerAndAPortOfItsList() {
        let deny = F.rule(.deny, server: .group(Self.voip.id))
        let engine = Self.engine([deny], hostGroups: [Self.voip])
        #expect(engine.evaluate(F.req(host: "eu.voice.example", port: 443), now: F.t0).action == .deny)
        #expect(engine.evaluate(F.req(host: "sip.example.org", port: 5060, transport: .udp), now: F.t0).action == .deny)
        #expect(engine.evaluate(F.req(host: "eu.voice.example", port: 8080), now: F.t0).action == .allow)
        #expect(engine.evaluate(F.req(host: "sip.example.org", port: 5060, transport: .tcp), now: F.t0).action == .allow)
        #expect(engine.evaluate(F.req(host: "other.example", port: 443), now: F.t0).action == .allow)
    }

    @Test func anOwnApplicationWithoutPortsTakesAnyPortAndAPlainGroupIgnoresPorts() {
        let open = HostGroup(name: "Any port", entries: ["voice.example"], kind: .application)
        #expect(Self.engine([F.rule(.deny, server: .group(open.id))], hostGroups: [open]).evaluate(F.req(host: "voice.example", port: 9), now: F.t0).action == .deny)
        var plain = HostGroup(name: "Plain", entries: ["voice.example"])
        plain.ports = ["443"]
        #expect(Self.engine([F.rule(.deny, server: .group(plain.id))], hostGroups: [plain]).evaluate(F.req(host: "voice.example", port: 9), now: F.t0).action == .deny)
    }

    @Test func portsThatDoNotReadMatchNothingAndAreRefusedByTheFilter() {
        let broken = HostGroup(name: "Broken", entries: ["voice.example"], kind: .application, ports: ["abc"])
        #expect(Self.engine([F.rule(.deny, server: .group(broken.id))], hostGroups: [broken]).evaluate(F.req(host: "voice.example", port: 443), now: F.t0).action == .allow)
        let configuration = RuleEngine.Configuration(rules: [], groups: [F.group], mode: .silentAllow, hostGroups: [broken])
        #expect(!ConfigurationValidator.problems(in: configuration).isEmpty)
    }

    @Test func theRulesOwnPortStillAppliesOnTopOfTheObjects() {
        let engine = Self.engine([F.rule(.deny, server: .group(Self.voip.id), port: .single(443))], hostGroups: [Self.voip])
        #expect(engine.evaluate(F.req(host: "eu.voice.example", port: 443), now: F.t0).action == .deny)
        #expect(engine.evaluate(F.req(host: "sip.example.org", port: 5060, transport: .udp), now: F.t0).action == .allow)
    }

    @Test func anOwnApplicationRoundTripsAndOldGroupsDecode() throws {
        let back = try JSONDecoder().decode(HostGroup.self, from: JSONEncoder().encode(Self.voip))
        #expect(back == Self.voip && back.kind == .application && back.isWellFormed)
        let old = Data(#"{"id":"\#(UUID().uuidString)","name":"Old","entries":["a.example"]}"#.utf8)
        let group = try JSONDecoder().decode(HostGroup.self, from: old)
        #expect(group.ports.isEmpty && group.kind == .group)
    }


    @Test func whereUsedFindsRulesByTagAndByOwnApplication() {
        let byTag = F.rule(.deny, app: .tag("social"))
        let byApp = F.rule(.deny, server: .group(Self.voip.id))
        let other = F.rule(.deny, app: .tag("dev"))
        let tagged = ReferenceFinder.references(to: .tag(" Social "), rules: [byTag, other, byApp])
        #expect(tagged.compactMap(\.ruleID) == [byTag.id])
        let used = ReferenceFinder.references(to: .hostGroup(Self.voip.id), rules: [byTag, other, byApp])
        #expect(used.compactMap(\.ruleID) == [byApp.id])
    }
}
