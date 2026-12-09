import Foundation
import Testing
@testable import ENGFCore

@Suite("Cutting open connections") struct OpenFlowCutTests {
    typealias F = Fx

    private func engine(_ rules: [Rule]) -> RuleEngine { RuleEngine(.init(rules: rules, groups: [F.group])) }

    private func deny(_ lifetime: RuleLifetime) -> Rule {
        var rule = F.rule(.deny)
        rule.lifetime = lifetime
        return rule
    }

    private func cuts(_ rules: [Rule], after old: [Rule] = []) -> Bool {
        OpenFlowCut.applies(to: F.req(), new: engine(rules), old: engine(old), now: F.t0)
    }

    @Test(arguments: [RuleLifetime.untilLogout, .until(F.t0.addingTimeInterval(300))])
    func aNewTemporaryDenyCuts(lifetime: RuleLifetime) { #expect(cuts([deny(lifetime)])) }

    @Test func aLastingDenyLeavesOpenConnectionsAlone() { #expect(!cuts([deny(.forever)])) }

    @Test func aDenyThatWasAlreadyThereCutsNothingMore() {
        let rule = deny(.untilLogout)
        #expect(!cuts([rule], after: [rule]))
    }

    @Test func anAllowTurnedIntoATemporaryDenyCuts() {
        var rule = deny(.untilLogout)
        let denied = rule
        rule.action = .allow
        #expect(cuts([denied], after: [rule]))
    }

    @Test func aTemporaryAllowOrAnUnrelatedRuleCutsNothing() {
        var allow = F.rule(.allow)
        allow.lifetime = .untilLogout
        #expect(!cuts([allow]))
        #expect(!cuts([]))
    }

    private let schedule = Schedule(name: "Block", weekdays: [], windows: [.init(start: 20 * 60, end: 21 * 60)])

    private func at(_ hour: Int, _ minute: Int) -> Date {
        Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 8, hour: hour, minute: minute))!
    }

    private func scheduled(_ rules: [Rule]) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], mode: .silentAllow)
        configuration.schedules = [schedule]
        return RuleEngine(configuration)
    }

    private func switching(_ own: RuleAction, _ during: RuleAction) -> Rule {
        var rule = F.rule(own)
        rule.scheduleID = schedule.id
        rule.scheduledAction = during
        return rule
    }

    private func cuts(_ engine: RuleEngine, from: Date, to: Date) -> Bool {
        OpenFlowCut.applies(to: F.req(), engine: engine, since: from, now: to)
    }

    @Test func aScheduleThatStartsDenyingCuts() {
        let engine = scheduled([switching(.allow, .deny)])
        #expect(cuts(engine, from: at(19, 59), to: at(20, 0)))
        #expect(!cuts(engine, from: at(20, 0), to: at(20, 1)))
        #expect(!cuts(engine, from: at(20, 59), to: at(21, 0)))
    }

    @Test func aScheduledAllowThatEndsCutsWhereADenyIsLeft() {
        #expect(cuts(scheduled([switching(.deny, .allow)]), from: at(20, 59), to: at(21, 0)))
    }

    @Test func aScheduledAskCutsNothing() {
        #expect(!cuts(scheduled([switching(.allow, .ask)]), from: at(19, 59), to: at(20, 0)))
    }

    @Test func aTemporaryRuleRunningOutIsNotASchedule() {
        var allow = F.rule(.allow)
        allow.lifetime = .until(at(19, 30))
        #expect(!cuts(scheduled([allow, F.rule(.deny)]), from: at(19, 29), to: at(19, 31)))
    }

    @Test func savingAScheduledDenyInsideItsWindowCuts() {
        let rule = switching(.allow, .deny)
        #expect(OpenFlowCut.applies(to: F.req(), new: scheduled([rule]), old: scheduled([]), now: at(20, 30)))
        #expect(!OpenFlowCut.applies(to: F.req(), new: scheduled([rule]), old: scheduled([]), now: at(19, 30)))
    }
}
