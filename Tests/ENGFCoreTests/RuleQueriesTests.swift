import Foundation
import Testing
@testable import ENGFCore

@Suite("Rust rule queries") struct RuleQueriesTests {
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
