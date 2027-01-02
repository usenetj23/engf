import Foundation
import Testing
@testable import ENGFCore

@Suite("Redundant rules") struct RedundancyTests {
    private func redundant(_ rules: [Rule], groups: [RuleGroup] = [Fx.group], profiles: [Profile] = [], blocklists: [Blocklist] = [],
                           followsAliases: Bool = false) -> [UUID: UUID] {
        let found = RuleAnalyzer.suggestions(rules: rules, groups: groups, profiles: profiles,
                                             blocked: BlocklistIndex(lists: blocklists), followsAliases: followsAliases,
                                             now: Fx.t0, appInstalled: { _ in true })
        return Dictionary(uniqueKeysWithValues: found.compactMap { s in s.coveredBy.map { (s.ruleID, $0) } })
    }

    private let broad = Fx.rule(.allow)
    private let narrow = Fx.rule(.allow, server: .host("api.example.com"))

    @Test func namesTheRuleThatCoversIt() {
        #expect(redundant([broad, narrow]) == [narrow.id: broad.id])
    }

    @Test func aRuleInAGroupThatIsOffCoversNothing() {
        let off = RuleGroup(name: "Off", isEnabled: false)
        let cover = Fx.rule(.allow, group: off)
        #expect(redundant([cover, narrow], groups: [Fx.group, off]).isEmpty)
    }

    @Test func aCoverMissingFromAProfileThatUsesTheRuleCoversNothing() {
        let other = RuleGroup(name: "Other")
        let cover = Fx.rule(.allow, group: other)
        let work = Profile(name: "Work", enabledGroupIDs: [Fx.group.id])
        #expect(redundant([cover, narrow], groups: [Fx.group, other], profiles: [work]).isEmpty)
    }

    @Test func aCoverThatEndsSoonerCoversNothing() {
        let temporary = Fx.rule(.allow, lifetime: .until(Fx.t0.addingTimeInterval(60)))
        #expect(redundant([temporary, narrow]).isEmpty)
    }

    @Test func anOppositeRuleBetweenThemKeepsTheNarrowOne() {
        let deny = Fx.rule(.deny, server: .domain("example.com"))
        #expect(redundant([broad, deny, narrow])[narrow.id] == nil)
    }

    @Test func anAllowThatBeatsAnAliasIsNotRedundant() throws {
        let all = Fx.rule(.allow, app: .app(Fx.safari.ref())), list = Fx.blocklist(["*.tracker.example"])
        let servers: [ServerMatcher] = [.host("metrics.shop.example"), .domain("shop.example"),
                                        .cidr(try #require(CIDR("198.51.100.7")))]
        for server in servers {
            let one = Fx.rule(.allow, app: .app(Fx.safari.ref()), server: server)
            #expect(redundant([all, one], blocklists: [list], followsAliases: true).isEmpty, "\(server)")
            if case .cidr = server { #expect(redundant([all, one], blocklists: [list]).isEmpty) } else { #expect(redundant([all, one], blocklists: [list]) == [one.id: all.id]) }
            #expect(redundant([all, one], followsAliases: true) == [one.id: all.id], "no list, nothing to beat")
            var c = RuleEngine.Configuration(rules: [all, one], groups: [Fx.group], blocklists: [list], mode: .alert)
            c.blocklistsFollowAliases = true
            var request = Fx.req(Fx.safari, host: "metrics.shop.example", ip: "198.51.100.7")
            request.aliases = ["metrics.shop.example": ["x.tracker.example"]]
            #expect(RuleEngine(c).evaluate(request).matchedRuleID == one.id)
            c.rules = [all]
            #expect(RuleEngine(c).evaluate(request).action == .deny)
        }
        let domain = Fx.rule(.allow, app: .app(Fx.safari.ref()), server: .domain("shop.example"))
        #expect(redundant([all, domain], blocklists: [Fx.blocklist(["shop.example"])], followsAliases: true).isEmpty)
        let wide = Fx.rule(.allow, app: .app(Fx.safari.ref()), server: .cidr(try #require(CIDR("198.51.100.0/24"))))
        let single = Fx.rule(.allow, app: .app(Fx.safari.ref()), server: .cidr(try #require(CIDR("198.51.100.7"))))
        #expect(redundant([wide, single], blocklists: [Fx.blocklist(["*.tracker.example", "198.51.100.0/24"])], followsAliases: true).isEmpty)
        #expect(redundant([all, wide], blocklists: [Fx.blocklist(["198.51.100.0/24"])], followsAliases: true).isEmpty)
        let host = Fx.rule(.allow, app: .app(Fx.safari.ref()), server: .host("metrics.shop.example"))
        #expect(redundant([domain, host], blocklists: [list], followsAliases: true) == [host.id: domain.id])
        let range = Fx.rule(.allow, app: .app(Fx.safari.ref()), server: .cidr(try #require(CIDR("198.51.100.0/24"))))
        #expect(redundant([all, range], blocklists: [list], followsAliases: true) == [range.id: all.id])
        let deny = [Fx.rule(.deny), Fx.rule(.deny, server: .host("metrics.shop.example"))]
        #expect(redundant(deny, blocklists: [list], followsAliases: true) == [deny[1].id: deny[0].id])
    }

    @Test func aBlocklistThatWouldWinKeepsTheNarrowAllow() throws {
        let entry = try #require(BlocklistEntry("api.example.com"))
        let list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"), entries: [entry])
        #expect(redundant([broad, narrow], blocklists: [list]).isEmpty)
    }

    @Test func ofTwoIdenticalRulesOneIsKept() {
        let older = Fx.rule(.allow, server: .host("api.example.com"), created: Fx.t0.addingTimeInterval(-10))
        #expect(redundant([older, narrow]) == [older.id: narrow.id])
    }

    @Test func deletingEverythingSuggestedChangesNoVerdict() {
        let rules = [Fx.rule(.allow, server: .domain("example.com")), narrow,
                     Fx.rule(.allow, server: .domain("api.example.com")),
                     Fx.rule(.allow, server: .host("api.example.com"), port: .single(443))]
        let gone = Set(redundant(rules).keys)
        let kept = rules.filter { !gone.contains($0.id) }
        #expect(gone.count == 3)
        #expect(kept.first?.condition.server == .domain("example.com"))
    }

    @Test(.timeLimit(.minutes(5))) func deletingWhatIsNamedChangesNothingForAnyThreeRules() {
        let off = RuleGroup(name: "Off", isEnabled: false)
        var pool: [Rule] = []
        for action in [RuleAction.allow, .deny] {
            pool += [Fx.rule(action), Fx.rule(action, server: .domain("example.com")), Fx.rule(action, server: .host("api.example.com")),
                     Fx.rule(action, server: .domain("example.com"), port: .single(443)), Fx.rule(action, port: .single(443))]
            var short = Fx.rule(action, server: .domain("example.com"))
            short.lifetime = .until(Fx.t0.addingTimeInterval(60))
            var first = Fx.rule(action, server: .domain("example.com"))
            first.isPriority = true
            var resting = Fx.rule(action)
            resting.groupID = off.id
            pool += [short, first, resting]
        }
        let asked = ["api.example.com", "www.example.com", "other.test"].flatMap { host in [443, 80].map { Fx.req(host: host, port: $0) } }
        func verdicts(_ rules: [Rule]) -> [RuleAction] {
            let engine = RuleEngine(.init(rules: rules, groups: [Fx.group, off]))
            return [0, 3_600].flatMap { later in asked.map { engine.evaluate($0, now: Fx.t0.addingTimeInterval(later)).action } }
        }
        var named = 0, wrong: [[Rule]] = []
        for a in pool.indices { for b in pool.indices where b > a { for c in pool.indices where c > b {
            let rules = [pool[a], pool[b], pool[c]], gone = Set(redundant(rules, groups: [Fx.group, off]).keys)
            guard !gone.isEmpty else { continue }
            named += 1
            if verdicts(rules) != verdicts(rules.filter { !gone.contains($0.id) }) { wrong.append(rules) }
        } } }
        #expect(named > 50 && wrong.isEmpty, "\(named) named, \(wrong.count) wrong, first: \(wrong.first.map { "\($0)" } ?? "")")
    }

    @Test func aRuleForOneCountryDoesNotCoverEveryCountry() {
        var local = broad
        local.condition.geo = .countries(["PL"])
        #expect(!RuleAnalyzer.covers(local, narrow))
    }
}
