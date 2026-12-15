import Foundation
import Testing
@testable import ENGFCore

@Suite("Developer rules") struct DeveloperRuleTests {
    typealias F = Fx

    static let slackTeam = DeveloperRef(teamID: "BQR82RBBHL", name: "Slack Technologies")

    private func verdict(_ rules: [Rule], _ app: AppIdentity = F.slack) -> UUID? {
        F.engine(rules).evaluate(F.req(app)).matchedRuleID
    }

    @Test func matchesEveryProgramOfTheTeamAndNoOther() {
        let rule = F.rule(.deny, app: .developer(Self.slackTeam))
        let sibling = AppIdentity(name: "Huddle", bundleID: "com.tinyspeck.huddle", path: "/Applications/Huddle",
                                  signing: .developer("Slack Technologies", team: "BQR82RBBHL"))
        #expect(verdict([rule]) == rule.id)
        #expect(verdict([rule], sibling) == rule.id)
        #expect(verdict([rule], F.safari) == nil)
        #expect(verdict([rule], F.node) == nil)
    }

    @Test func needsASignatureThatValidates() {
        var forged = F.node
        forged.signing.teamID = Self.slackTeam.teamID
        #expect(verdict([F.rule(.allow, app: .developer(Self.slackTeam))], forged) == nil)
    }

    @Test func theApplicationsOwnRuleWinsAndTheDevelopersBeatsAnyApp() {
        let any = F.rule(.allow)
        let developer = F.rule(.deny, app: .developer(Self.slackTeam))
        let own = F.rule(.allow, app: .app(F.slack.ref()))
        #expect(verdict([any, developer]) == developer.id)
        #expect(verdict([any, developer, own]) == own.id)
    }

    @Test func aDevelopersRuleCoversTheirApplicationBySignatureOnly() {
        let broad = F.rule(.allow, app: .developer(Self.slackTeam))
        #expect(RuleAnalyzer.includes(broad, F.rule(.allow, app: .app(F.slack.ref()))))
        #expect(!RuleAnalyzer.includes(broad, F.rule(.allow, app: .app(F.node.ref()))))
        #expect(!RuleAnalyzer.includes(broad, F.rule(.deny, app: .app(F.slack.ref()))))
    }

    @Test func survivesSaving() throws {
        let matcher = AppMatcher.developer(Self.slackTeam)
        #expect(try JSONDecoder().decode(AppMatcher.self, from: JSONEncoder().encode(matcher)) == matcher)
    }
}
