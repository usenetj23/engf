import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rule focus, lifetime order and logout") struct RuleFocusAndLifetimeTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    @Test func binocularsOfARuleFocusTheMonitorAndNavigationLiftsIt() throws {
        let m = try model()
        let group = try #require(m.defaultGroup)
        let rule = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("a.example")), groupID: group.id)))

        m.showInMonitor(rule: rule.id)
        #expect(m.route == .networkMonitor && m.monitorFocusRule == rule.id)
        #expect(m.focusTitle(rule: rule.id)?.contains("a.example") == true)

        m.navigate(to: .rules)
        #expect(m.monitorFocusRule == nil)
    }

    @Test func lifetimeColumnSortsSoonestToEndFirst() throws {
        let m = try model()
        let group = try #require(m.defaultGroup)
        let now = Date()
        let lifetimes: [RuleLifetime] = [.forever, .untilRestart, .until(now.addingTimeInterval(86_400)), .untilLogout,
                                         .until(now.addingTimeInterval(300)), .untilQuit]
        for (index, lifetime) in lifetimes.enumerated() {
            let app: AppMatcher = lifetime == .untilQuit ? .app(T.slack.ref()) : .any
            m.addRule(Rule(action: .allow, condition: RuleCondition(app: app, server: .host("h\(index).example")), lifetime: lifetime, groupID: group.id))
        }
        let sorted = m.ruleRows(suggestions: [:]).sorted { $0.lifetimeSort < $1.lifetimeSort }.map(\.rule.lifetime)
        #expect(sorted == [.until(now.addingTimeInterval(300)), .until(now.addingTimeInterval(86_400)), .untilQuit, .untilLogout, .untilRestart, .forever])
    }

    @Test func onlyUntilLogoutRulesEndWithTheSession() async throws {
        let m = try model()
        let group = try #require(m.defaultGroup)
        let logout = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("a.example")), lifetime: .untilLogout, groupID: group.id)))
        let restart = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("b.example")), lifetime: .untilRestart, groupID: group.id)))

        await m.sessionWillEnd()

        #expect(m.rule(id: logout.id) == nil && m.rule(id: restart.id) != nil)
    }

    @Test func theServerColumnNamesTheCountriesARuleIsAbout() throws {
        let m = try model()
        let group = try #require(m.defaultGroup)
        m.addRule(Rule(action: .deny, condition: RuleCondition(geo: .countries(["CN", "RU"])), groupID: group.id))

        let row = try #require(m.ruleRows(suggestions: [:]).first { $0.rule.action == .deny && $0.rule.condition.geo != .any })

        #expect(row.serverText.hasSuffix(" in \(CountryCatalog.name(of: "CN")) or Russia"))
    }
}
