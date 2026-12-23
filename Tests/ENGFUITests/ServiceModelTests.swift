import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Blocking services") struct ServiceModelTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.installedServiceApp = { bundle in
            bundle == "com.philandro.anydesk" ? AppRef(name: "AnyDesk", bundleID: bundle, teamID: "T", path: "/Applications/AnyDesk.app") : nil
        }
        m.profiles = [Profile(name: "Home", enabledGroupIDs: []), Profile(name: "Work", enabledGroupIDs: [])]
        return m
    }

    @Test func blockingAddsOneGroupEnabledEverywhereAndUnblockingTakesTheRulesBack() throws {
        let m = try model()
        let anydesk = try #require(ServiceCatalog.service("anydesk"))
        let slack = try #require(ServiceCatalog.service("slack"))
        m.setService(anydesk, blocked: true)
        m.setService(slack, blocked: true)
        m.setService(anydesk, blocked: true)
        #expect(m.groups.filter { $0.id == ServiceCatalog.groupID }.count == 1)
        #expect(m.profiles.allSatisfy { $0.enabledGroupIDs.contains(ServiceCatalog.groupID) })
        #expect(m.isServiceBlocked(anydesk) && m.isServiceBlocked(slack))
        #expect(m.rules.count == 2 + slack.domains.count, "domain and app rule for AnyDesk, domains for Slack")

        m.setService(anydesk, blocked: false)
        #expect(!m.isServiceBlocked(anydesk) && m.isServiceBlocked(slack))
        #expect(m.rules.count == slack.domains.count)
    }

    @Test func aTurnedOffRuleOrGroupMeansNotBlocked() throws {
        let m = try model()
        let slack = try #require(ServiceCatalog.service("slack"))
        m.setService(slack, blocked: true)
        m.setRuleEnabled(m.rules[0].id, false)
        #expect(!m.isServiceBlocked(slack))
        m.setService(slack, blocked: true)
        #expect(m.isServiceBlocked(slack), "blocking again turns the rule back on")
        m.setGroupEnabled(ServiceCatalog.groupID, false)
        #expect(!m.isServiceBlocked(slack))
        m.setService(slack, blocked: true)
        #expect(m.isServiceBlocked(slack))
    }

    @Test func narrowerAllowRulesAreCountedAsExceptions() throws {
        let m = try model()
        let slack = try #require(ServiceCatalog.service("slack"))
        let mine = RuleGroup(name: "Mine")
        m.groups = [mine]
        let app = AppRef(name: "Chat", bundleID: "com.example", teamID: "T", path: "/x")
        m.rules = [
            Rule(action: .allow, condition: RuleCondition(app: .app(app), server: .host("files.slack.com")), groupID: mine.id),
            Rule(action: .allow, condition: RuleCondition(app: .app(app), server: .any), groupID: mine.id),
            Rule(action: .allow, condition: RuleCondition(app: .app(app), server: .domain("example.com")), groupID: mine.id),
        ]
        #expect(m.serviceExceptions(slack) == 1, "only a rule naming the service's servers gets through")
    }

    @Test func onlyAllowRulesOfTheDeveloperAreExceptionsToItsTelemetry() throws {
        let m = try model()
        let docker = try #require(ServiceCatalog.service("telemetry-docker"))
        let mine = RuleGroup(name: "Mine")
        m.groups = [mine]
        func allow(_ team: String) -> Rule {
            Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: "App", bundleID: "com.example.\(team)", teamID: team, path: "/\(team)")),
                                                          server: .host("api.segment.io")), groupID: mine.id)
        }
        m.rules = [allow("ABCDE12345"), allow("9BNSXJN65R")]
        #expect(m.serviceExceptions(docker) == 1)
        m.setService(docker, blocked: true)
        #expect(m.isServiceBlocked(docker))
        m.setService(docker, blocked: false)
        #expect(!m.isServiceBlocked(docker) && m.rules.count == 2)
    }

    @Test func readTopToBottomOnlyAnAllowAboveTheBlockIsAnException() throws {
        let m = try model()
        let slack = try #require(ServiceCatalog.service("slack"))
        let mine = RuleGroup(name: "Mine")
        m.groups = [mine]
        let app = AppRef(name: "Chat", bundleID: "com.example", teamID: "T", path: "/x")
        let allow = Rule(action: .allow, condition: RuleCondition(app: .app(app), server: .host("files.slack.com")), groupID: mine.id)
        m.rules = [allow]
        m.setService(slack, blocked: true)
        #expect(m.serviceExceptions(slack) == 1)
        let blocks = m.rules.map(\.id).filter { $0 != allow.id }
        m.evaluationOrder = blocks + [allow.id]
        #expect(m.serviceExceptions(slack) == 0, "the block above it decides")
        m.evaluationOrder = [allow.id] + blocks
        #expect(m.serviceExceptions(slack) == 1)
    }
}
