import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Schedules on rules, separators and application groups") struct RuleScheduleModelTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        return m
    }

    private func deny(_ m: AppModel) throws -> Rule {
        try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: m.groups[0].id)))
    }

    private var request: ConnectionRequest { ConnectionRequest(app: T.slack, host: nil, ip: "203.0.113.1", port: 443) }

    private func decides(_ m: AppModel, _ rule: Rule, hour: Int) -> Bool {
        let date = Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 8, hour: hour))!
        return m.evaluator?.evaluate(request, configuration: m.engineConfiguration, now: date).matchedRuleID == rule.id
    }

    private func office(_ m: AppModel) -> Schedule {
        var schedule = m.addSchedule(name: "Office")
        schedule.weekdays = []
        schedule.windows = [.init(start: 9 * 60, end: 17 * 60)]
        m.updateSchedule(schedule)
        return schedule
    }

    @Test func aSeparatorsScheduleGovernsItsRulesWithoutChangingThem() throws {
        let m = try model()
        let rule = try deny(m)
        let schedule = office(m)
        let section = m.addSeparator(name: "Work", color: .blue)
        m.assign([rule.id], toSeparator: section.id)
        m.setSchedule(schedule.id, ofSeparator: section.id)
        #expect(decides(m, rule, hour: 10))
        #expect(!decides(m, rule, hour: 18))
        #expect(m.rule(id: rule.id)?.sectionScheduleID == nil)
        m.setSchedule(nil, ofSeparator: section.id)
        #expect(decides(m, rule, hour: 18))
    }

    @Test func aScheduleInUseCannotBeDeleted() throws {
        let m = try model()
        var rule = try deny(m)
        let schedule = office(m)
        rule.scheduleID = schedule.id
        m.updateRule(rule)
        #expect(!m.deleteSchedule(schedule.id))
        #expect(m.schedules.map(\.id) == [schedule.id])
        rule.scheduleID = nil
        m.updateRule(rule)
        #expect(m.deleteSchedule(schedule.id))
        #expect(m.schedules.isEmpty)
    }

    @Test func schedulesTravelWithExportedRules() throws {
        let source = try model()
        var rule = try deny(source)
        let schedule = office(source)
        rule.scheduleID = schedule.id
        source.updateRule(rule)
        let section = source.addSeparator(name: "Work", color: .blue)
        source.assign([rule.id], toSeparator: section.id)
        source.setSchedule(schedule.id, ofSeparator: section.id)

        let target = try model()
        try target.importRules(from: source.exportRulesJSON(), mode: .merge)
        #expect(target.schedules.map(\.id) == [schedule.id])
        #expect(target.rules.first { $0.id == rule.id }?.scheduleID == schedule.id)
        #expect(target.ruleSeparators.first { $0.id == section.id }?.scheduleID == schedule.id)
    }

    @Test func theDNSSinkholeLeavesScheduledBlocksToTheFilter() throws {
        let m = try model()
        var rule = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain("example.com")), groupID: m.groups[0].id)))
        #expect(m.sinkholeDomains() == ["example.com"])
        rule.scheduleID = office(m).id
        m.updateRule(rule)
        #expect(m.sinkholeDomains().isEmpty)
    }

    @Test func aMergedRuleKeepsTheHoursOfItsSeparatorWhereTheOneHereHasNone() throws {
        let source = try model()
        let rule = try deny(source)
        let schedule = office(source)
        let section = source.addSeparator(name: "Work", color: .blue)
        source.assign([rule.id], toSeparator: section.id)
        let target = try model()
        try target.importRules(from: source.exportRulesJSON(), mode: .merge)
        target.deleteRule(rule.id)
        source.setSchedule(schedule.id, ofSeparator: section.id)

        try target.importRules(from: source.exportRulesJSON(), mode: .merge)
        #expect(decides(target, rule, hour: 10))
        #expect(!decides(target, rule, hour: 18))
    }

    @Test func choosingAScheduleStartsWithTheOppositeActionAndLeavingItClearsThat() throws {
        let m = try model()
        let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.slack.ref())), groupID: m.groups[0].id)))
        let schedule = office(m)
        var draft = RuleDraft(rule: rule)
        draft.chooseSchedule(schedule.id)
        let built = try draft.build().get()
        #expect(built.action == .allow && built.scheduledAction == .deny)
        m.updateRule(built)
        #expect(m.lifetimeText(of: built) == "Forever, Deny during Office")
        draft.chooseSchedule(nil)
        #expect(try draft.build().get().scheduledAction == nil)
    }
}
