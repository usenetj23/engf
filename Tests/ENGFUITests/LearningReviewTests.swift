import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Learning review") struct LearningReviewTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.clock = { Date().addingTimeInterval(-3_600) }
        m.chooseNewConnections(.learn)
        m.clock = { Date() }
        m.handle(.opened(T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1", count: 3)))
        m.handle(.opened(T.flow(T.slack, host: "files.chat.example", ip: "203.0.113.2")))
        m.handle(.opened(T.flow(T.slack, host: "cdn.other.example", ip: "203.0.113.5")))
        m.handle(.opened(T.flow(T.browser, host: "www.site.example", ip: "203.0.113.3")))
        m.refreshConnections()
        return m
    }

    private func finishLearning(_ m: AppModel) {
        m.endLearningIfDue(now: Date().addingTimeInterval(4 * 86_400))
    }

    @Test func endOfLearningOffersTheReview() throws {
        let m = try model()
        finishLearning(m)
        #expect(m.settings.learningReviewSince != nil && m.isLearningReviewShown && m.rules.isEmpty)
    }

    @Test func endingByHandKeepsTheReviewWithoutOpeningIt() throws {
        let m = try model()
        m.setMode(.alert, by: .user)
        #expect(m.settings.learningReviewSince != nil && !m.isLearningReviewShown)
    }

    @Test func groupsByApplicationAndDomain() throws {
        let m = try model()
        finishLearning(m)
        let items = m.learningReview()
        #expect(items.map(\.app.name) == ["Slack", "Browser"])
        #expect(items.first?.servers.map(\.title) == ["chat.example", "other.example"])
    }

    @Test func suggestsWithoutMakingRules() throws {
        let m = try model()
        m.trackerCatalog = TrackerCatalog(version: 1, trackers: [
            .init(name: "Pixel", company: "Adco", category: .advertising, domains: ["other.example"])
        ])
        finishLearning(m)
        let slack = try #require(m.learningReview().first { $0.app.name == "Slack" })
        #expect(slack.suggestion.advice == .allowServers(except: [.domain("other.example")]))
        #expect(m.rules.isEmpty, "a suggestion is never a rule by itself")
        m.applyLearningReview([:])
        #expect(m.rules.isEmpty)
    }

    @Test func leavesOutWhatARuleAlreadyDecidesAndWhatIsOlder() throws {
        let m = try model()
        let group = try #require(m.defaultGroup)
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.browser.ref()), server: .any, port: .any,
                                                              transport: .any, direction: .outgoing), groupID: group.id))
        m.handle(.opened(T.flow(T.slack, host: "old.past.example", ip: "203.0.113.9", ago: 10 * 86_400)))
        m.refreshConnections()
        finishLearning(m)
        let items = m.learningReview()
        #expect(items.map(\.app.name) == ["Slack"])
        #expect(items.first?.servers.map(\.title) == ["chat.example", "other.example"])
    }

    @Test func askingMakesNoRules() throws {
        let m = try model()
        finishLearning(m)
        m.applyLearningReview(Dictionary(uniqueKeysWithValues: m.learningReview().map { ($0.id, LearningAnswer.ask) }))
        #expect(m.rules.isEmpty && m.settings.learningReviewSince == nil && !m.isLearningReviewShown)
    }

    @Test func allowsOnlyTheTickedDomains() throws {
        let m = try model()
        finishLearning(m)
        let slack = try #require(m.learningReview().first)
        let chat = try #require(slack.servers.first)
        m.applyLearningReview([slack.id: .allowListed([chat.id])])
        #expect(m.rules.map(\.condition.server) == [.domain("chat.example")])
        #expect(m.rules.allSatisfy { $0.action == .allow && $0.condition.direction == .outgoing })
    }

    @Test(arguments: [(LearningAnswer.allowAnywhere, RuleAction.allow), (.block, .deny)])
    func wholeApplicationAnswersMakeOneRule(answer: LearningAnswer, action: RuleAction) throws {
        let m = try model()
        finishLearning(m)
        let slack = try #require(m.learningReview().first)
        m.applyLearningReview([slack.id: answer])
        let rule = try #require(m.rules.first)
        #expect(m.rules.count == 1 && rule.action == action && rule.condition.server == .any)
        #expect(rule.condition.app == .app(T.slack.ref()))
    }
}
