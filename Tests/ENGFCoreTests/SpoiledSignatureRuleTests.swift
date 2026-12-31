import Foundation
import Testing
@testable import ENGFCore

@Suite("Rules for a program that spoils its signature") struct SpoiledSignatureRuleTests {
    typealias F = Fx

    static let team = "BQR82RBBHL"
    static let valid: UInt32 = 0x1, debugged: UInt32 = 0x10000000, adHoc: UInt32 = 0x2, platform: UInt32 = 0x4000000

    static func spoiled(_ app: AppIdentity = F.slack, team: String? = team, status: UInt32 = valid, kind: CodeSigning.Kind = .unsigned) -> AppIdentity {
        var app = app
        app.signing = CodeSigning(kind: kind, cdhash: "00")
        app.signing.claimed = ClaimedSigner(identifier: app.bundleID, teamID: team, status: status)
        return app
    }

    private func verdict(_ rules: [Rule], _ app: AppIdentity, mode: OperatingMode = .alert) -> Verdict {
        F.engine(rules, mode: mode).evaluate(F.req(app), now: F.t0)
    }

    private static let matchers: [AppMatcher] = [.app(F.slack.ref()), .developer(DeveloperRef(teamID: team, name: "Slack"))]

    @Test(arguments: matchers) func denyAndAskStillHold(_ matcher: AppMatcher) {
        for action in [RuleAction.deny, .ask] {
            let rule = F.rule(action, app: matcher), broad = F.rule(.allow)
            for app in [F.slack, Self.spoiled(), Self.spoiled(status: Self.debugged), Self.spoiled(kind: .adHoc)] {
                let found = verdict([broad, rule], app)
                #expect(found.matchedRuleID == rule.id && found.action == action, "\(action) \(app.signing)")
            }
        }
    }

    @Test(arguments: matchers) func nothingThatOpensDoes(_ matcher: AppMatcher) {
        var managed = F.rule(.allow, app: matcher), priority = managed
        managed.isManaged = true
        priority.isPriority = true
        for rule in [F.rule(.allow, app: matcher), managed, priority] {
            for (mode, action) in [(OperatingMode.silentDeny, RuleAction.deny), (.alert, .ask)] {
                #expect(verdict([rule], F.slack, mode: mode).action == .allow)
                let found = verdict([rule], Self.spoiled(), mode: mode)
                #expect(found.action == action && found.matchedRuleID == nil)
            }
        }
    }

    @Test(arguments: matchers) func aRuleWithAnExpressionHoldsToo(_ matcher: AppMatcher) {
        for action in [RuleAction.deny, .ask] {
            let rule = F.rule(action, app: matcher, server: .regex("^wss-.*\\.slack\\.com$"))
            for app in [F.slack, Self.spoiled()] {
                let found = verdict([F.rule(.allow), rule], app)
                #expect(found.matchedRuleID == rule.id && found.action == action)
                #expect(F.engine([F.rule(.allow), rule]).evaluate(F.req(app, host: "example.com"), now: F.t0).action == .allow)
            }
        }
    }

    @Test func startedByHoldsToo() {
        let slack = F.slack.ref(), claimed = ResponsibleApp(Self.spoiled())
        var child = F.node, grandchild = F.node
        child.responsible = claimed
        grandchild.ancestors = [ResponsibleApp(F.node), claimed]
        for (app, isDeep) in [(child, false), (grandchild, true)] {
            func rule(_ action: RuleAction) -> Rule {
                var rule = F.rule(action)
                rule.condition.via = slack
                rule.condition.viaAnyDepth = isDeep ? true : nil
                return rule
            }
            let deny = rule(.deny), ask = rule(.ask), broad = F.rule(.deny)
            #expect(verdict([F.rule(.allow), deny], app).matchedRuleID == deny.id)
            #expect(verdict([ask], app).matchedRuleID == ask.id)
            #expect(verdict([ask, broad], app).matchedRuleID == broad.id)
            #expect(verdict([rule(.allow)], app, mode: .silentDeny).action == .deny)
        }
    }

    @Test(arguments: matchers) func isListedWithWhatHoldsIt(_ matcher: AppMatcher) {
        let list = RuleList([F.rule(.allow, app: matcher), F.rule(.deny, app: matcher), F.rule(.ask, app: matcher)])
        #expect(list.naming(F.slack) == [0, 1, 2] && list.naming(Self.spoiled()) == [1, 2] && list.counts(naming: [Self.spoiled()]) == [2])
    }

    @Test(arguments: matchers) func anotherSignerIsNotMeant(_ matcher: AppMatcher) {
        let rule = F.rule(.deny, app: matcher)
        for app in [Self.spoiled(team: "ABCDE12345"), Self.spoiled(team: nil), Self.spoiled(status: Self.valid | Self.adHoc), Self.spoiled(team: nil, status: Self.platform)] {
            #expect(verdict([rule], app).matchedRuleID == nil)
        }
    }

    @Test func applesOwnNeedsTheKernelsMark() {
        let rule = F.rule(.deny, app: .app(F.safari.ref()))
        #expect(verdict([rule], Self.spoiled(F.safari, team: nil, status: Self.platform)).matchedRuleID == rule.id)
        #expect(verdict([rule], Self.spoiled(F.safari, team: nil)).matchedRuleID == nil)
    }

    @Test func posingToBeAskedAboutDoesNotHelp() {
        let ask = F.rule(.ask, app: .app(F.slack.ref())), deny = F.rule(.deny)
        #expect(verdict([ask, deny], F.slack).matchedRuleID == ask.id)
        let found = verdict([ask, deny], Self.spoiled())
        #expect(found.matchedRuleID == deny.id && found.action == .deny)
        #expect(verdict([ask], Self.spoiled(), mode: .silentDeny).action == .deny)
    }

    @Test func itIsSaidWhyItWasNotAsked() throws {
        let ask = F.rule(.ask, app: .app(F.slack.ref()))
        func said(_ rules: [Rule], _ app: AppIdentity, _ mode: OperatingMode) -> [String] {
            ConnectionExplainer.explain(request: F.req(app), engine: F.engine(rules, mode: mode), now: F.t0).suggestedFix.filter { $0.contains("did not ask") }
        }
        #expect(said([ask], Self.spoiled(), .silentDeny).count == 1 && said([ask, F.rule(.deny)], Self.spoiled(), .alert).count == 1)
        #expect(said([ask], F.slack, .silentDeny).isEmpty && said([ask], Self.spoiled(), .alert).isEmpty && said([], Self.spoiled(), .silentDeny).isEmpty)
        let explained = F.engine([ask], mode: .silentDeny).explain(F.req(Self.spoiled()), now: F.t0)
        #expect(try #require(explained.first).givesWay && explained.count == 1 && explained[0].applies && !explained[0].decided)
        let entry = LogEntry(id: 1, at: F.t0, appID: F.slack.id, appName: "Slack", action: .deny, host: "wss-primary.slack.com", ip: "203.0.113.24", port: 443, transport: .tcp, direction: .outgoing,
                             interface: "en0", country: "", reason: verdict([ask], Self.spoiled(), mode: .silentDeny).reason, ruleID: nil, bundleID: F.slack.bundleID ?? "", path: F.slack.path)
        #expect(ConnectionExplainer.explain(entry: entry, app: Self.spoiled(), engine: F.engine([ask], mode: .silentDeny), now: F.t0).suggestedFix.contains { $0.contains("did not ask") })
    }

    @Test func anotherInfoPlistDoesNotHelp() {
        var app = Self.spoiled()
        app.bundleID = "com.example.other"
        let rule = F.rule(.deny, app: .app(F.slack.ref()))
        #expect(verdict([rule], app).matchedRuleID == rule.id)
    }

    @Test func whatItStartsIsHeldBackToo() {
        var rule = F.rule(.deny, app: .app(F.slack.ref()))
        rule.coversHelpers = true
        var started = F.node
        started.responsible = ResponsibleApp(Self.spoiled())
        #expect(verdict([rule], started).matchedRuleID == rule.id)
        rule.action = .allow
        #expect(verdict([rule], started, mode: .silentDeny).action == .deny)
    }

    @Test func isShownAsNotSigned() {
        let app = Self.spoiled()
        #expect(app.signing.summary == CodeSigning(kind: .unsigned).summary && !app.signing.isVerified && app.signing.signerName == nil && app.signing.teamID == nil)
        #expect(ProgramWarning.of(app, host: nil).contains(.brokenSignature))
        #expect(app.ref().identifyBy == .path && app.ref().teamID == nil)
    }

    @Test func oldRecordsAreStillRead() throws {
        #expect(try JSONDecoder().decode(CodeSigning.self, from: Data(#"{"kind":"unsigned"}"#.utf8)).claimed == nil)
        let signing = Self.spoiled().signing
        #expect(try JSONDecoder().decode(CodeSigning.self, from: JSONEncoder().encode(signing)) == signing)
    }
}
