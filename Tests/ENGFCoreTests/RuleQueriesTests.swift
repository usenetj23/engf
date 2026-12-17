import Foundation
import Testing
@testable import ENGFCore

@Suite("Rust rule queries") struct RuleQueriesTests {
    private static let lookup: @Sendable (String) -> String? = { ip in ip.hasPrefix("203.") ? "PL" : ip.hasPrefix("198.") ? "de" : nil }

    @Test func answersAboutConnectionsAsSwiftDid() throws {
        var r = RuleCoreFixture.Seeded(state: 5), checks = Set<RuleCheck>(), applied = 0, deciding = 0, named = 0
        for round in 0..<90 {
            var configuration = RuleCoreFixture.configuration(&r, rules: [3, 40, 120][round % 3])
            configuration.rules += (0..<10).map { _ in RuleCoreFixture.closeRule(&r) }
            var group = RuleCoreFixture.closedGroup
            if r.pick(2) == 0 { group.scheduleID = RuleIndexFixture.schedule.id }
            configuration.appGroups.append(group)
            let engine = RuleEngine(configuration, countryLookup: Self.lookup)
            try #require(engine.core != nil)
            for request in RuleCoreFixture.requests(&r, count: 40) + RuleCoreFixture.closeRequests() {
                let expected = engine.referenceExplain(request, now: Fx.t0), explained = engine.explain(request, now: Fx.t0)
                if explained != expected { Issue.record("\(request)\nSwift: \(expected)\nRust: \(explained)"); return }
                let applicable = engine.applicableInSwift(for: request, now: Fx.t0)
                #expect(engine.applicableRules(for: request, now: Fx.t0) == applicable)
                let isNamed = engine.referenceHasNamedServerRule(for: request.app, now: Fx.t0)
                #expect(engine.hasNamedServerRule(for: request.app, now: Fx.t0) == isNamed)
                checks.formUnion(expected.flatMap(\.checks))
                applied += applicable.count; deciding += expected.count(where: \.decided); named += isNamed ? 1 : 0
            }
        }
        let neverMet: Set<RuleCheck.Kind> = [.turnedOn, .groupOn, .inProfile, .notExpired]
        for kind in RuleCheck.Kind.allCases where kind != .sectionOn && kind != .thisMac {
            #expect(checks.contains(RuleCheck(kind, false)) != (kind == .application), "\(kind) never failed")
            #expect(checks.contains(RuleCheck(kind, true)) != neverMet.contains(kind), "\(kind)")
        }
        #expect(applied > 1_000 && deciding > 1_000 && named > 100)
    }

    @Test func anExpressionOutOfTimeIsShownAsTheDecisionTookIt() throws {
        let host = String(repeating: "a", count: 60) + ".test"
        for (action, isMet) in [(RuleAction.deny, true), (.allow, false)] {
            let rule = Fx.rule(action, app: .app(Fx.slack.ref()), server: .regex("(a+)+b"))
            let explained = Fx.engine([rule]).explain(Fx.req(host: host), now: Fx.t0)
            #expect(explained.first?.checks.contains(RuleCheck(.server, isMet)) == true && explained.first?.decided == isMet)
        }
    }

    @Test func looksProgramsUpAsSwiftDid() {
        var r = RuleCoreFixture.Seeded(state: 9), found = 0
        let apps = RuleCoreFixture.apps + RuleCoreFixture.closeRequests().map(\.app)
        for _ in 0..<60 {
            let configuration = RuleCoreFixture.configuration(&r, rules: 80)
            let rules = configuration.rules + (0..<20).map { _ in RuleCoreFixture.closeRule(&r) }
            let groups = configuration.appGroups + [RuleCoreFixture.closedGroup]
            let list = RuleList(rules, appGroups: groups), reference = ReferenceRuleList(rules: rules, appGroups: groups)
            let counts = list.counts(naming: apps)
            for (app, count) in zip(apps, counts) {
                let naming = reference.naming(app)
                #expect(list.naming(app).map { rules[$0] } == naming && count == naming.count)
                #expect(list.reaching(app).map { rules[$0].id } == reference.reaching(app).map(\.id))
                found += count
            }
            #expect(RuleEngine.precedenceOrder(rules: rules, blocklists: configuration.blocklists)
                == RuleEngine.referencePrecedenceOrder(rules: rules, blocklists: configuration.blocklists))
        }
        #expect(found > 1_000)
        let none = RuleList([])
        #expect(none.naming(Fx.slack).isEmpty && none.counts(naming: []).isEmpty && none.counts(naming: [Fx.slack]) == [0])
        #expect(RuleEngine.precedenceOrder(rules: [], blocklists: []).isEmpty)
    }
}
