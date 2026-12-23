import Foundation
import Testing
@testable import ENGFCore

@Suite("Rules, sections and application groups on a schedule") struct RuleScheduleTests {
    private let group = RuleGroup(name: "Rules")
    private let office = Schedule(name: "Office", weekdays: [], windows: [.init(start: 9 * 60, end: 17 * 60)])
    private let evening = Schedule(name: "Evening", weekdays: [], windows: [.init(start: 16 * 60, end: 22 * 60)])

    private func at(_ hour: Int) -> Date {
        Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 8, hour: hour))!
    }

    private var request: ConnectionRequest {
        ConnectionRequest(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .adHoc),
                          endpoint: Endpoint(host: "ads.example.com", ip: "203.0.113.7", port: 443, transport: .tcp),
                          direction: .outgoing)
    }

    private func deny(_ condition: RuleCondition = RuleCondition()) -> Rule {
        Rule(action: .deny, condition: condition, groupID: group.id)
    }

    private func engine(_ rules: [Rule], appGroups: [AppGroup] = [], blocklists: [Blocklist] = [],
                        schedules: [Schedule], listSchedules: [UUID: UUID] = [:]) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [group], blocklists: blocklists, appGroups: appGroups,
                                                     mode: .silentAllow)
        configuration.schedules = schedules
        configuration.listSchedules = listSchedules
        return RuleEngine(configuration)
    }

    @Test func aScheduledRuleAppliesOnlyWhileItsScheduleIsOpen() {
        var rule = deny()
        rule.scheduleID = office.id
        let engine = engine([rule], schedules: [office])
        #expect(engine.evaluate(request, now: at(10)).action == .deny)
        #expect(engine.evaluate(request, now: at(18)).action == .allow)
    }

    @Test func aRuleWithAnActionForTheScheduleKeepsItsOwnOutsideIt() {
        var rule = Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
        rule.scheduleID = office.id
        rule.scheduledAction = .deny
        let engine = engine([rule], schedules: [office])
        let inside = engine.evaluate(request, now: at(10)), outside = engine.evaluate(request, now: at(18))
        #expect(inside.action == .deny)
        #expect(outside.action == .allow)
        #expect(inside.matchedRuleID == rule.id && outside.matchedRuleID == rule.id)
    }

    @Test func theActionForTheScheduleCountsWhenRulesTie() {
        var switching = Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
        switching.scheduleID = office.id
        switching.scheduledAction = .deny
        let allow = Rule(action: .allow, condition: RuleCondition(), createdAt: Date.distantFuture, groupID: group.id)
        let engine = engine([switching, allow], schedules: [office])
        #expect(engine.evaluate(request, now: at(10)).matchedRuleID == switching.id)
        #expect(engine.evaluate(request, now: at(18)).matchedRuleID == allow.id)
    }

    @Test func aMissingScheduleLeavesTheRulesOwnAction() {
        var rule = deny()
        rule.scheduleID = UUID()
        rule.scheduledAction = .allow
        #expect(engine([rule], schedules: []).evaluate(request, now: at(10)).action == .deny)
    }

    @Test func theActionForTheScheduleTravels() throws {
        var rule = deny()
        rule.scheduleID = office.id
        rule.scheduledAction = .allow
        let decoded = try RulesArchive.decode(RulesArchive(groups: [group], rules: [rule], schedules: [office]).encoded())
        #expect(decoded.rules.first?.scheduledAction == .allow)
        var other = RuleEngine.Configuration(rules: [rule], groups: [group])
        let before = other.fingerprint
        other.rules[0].scheduledAction = .ask
        #expect(other.fingerprint != before)
        rule.scheduledAction = .pass
        #expect(!RuleValidator.validate(rule).isEmpty)
    }

    @Test func aScheduleThatNoLongerExistsIsNeverOpen() {
        var rule = deny()
        rule.scheduleID = UUID()
        #expect(engine([rule], schedules: [office]).evaluate(request, now: at(10)).action == .allow)
    }

    @Test func theRulesScheduleAndItsSectionsMustBothBeOpen() {
        var rule = deny()
        rule.scheduleID = office.id
        rule.sectionScheduleID = evening.id
        let engine = engine([rule], schedules: [office, evening])
        #expect(engine.evaluate(request, now: at(10)).action == .allow)
        #expect(engine.evaluate(request, now: at(16)).action == .deny)
        #expect(engine.evaluate(request, now: at(19)).action == .allow)
    }

    @Test func rulesForAScheduledApplicationGroupFollowIt() {
        var tools = AppGroup(name: "Tools", members: [AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path)])
        tools.scheduleID = office.id
        let rule = deny(RuleCondition(app: .group(tools.id)))
        let engine = engine([rule], appGroups: [tools], schedules: [office])
        #expect(engine.evaluate(request, now: at(10)).action == .deny)
        #expect(engine.evaluate(request, now: at(18)).action == .allow)
    }

    @Test func aScheduledBlocklistBlocksOnlyWhileOpen() {
        let list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"), entries: [BlocklistEntry("ads.example.com")!])
        let engine = engine([], blocklists: [list], schedules: [office], listSchedules: [list.id: office.id])
        #expect(engine.evaluate(request, now: at(10)).action == .deny)
        #expect(engine.evaluate(request, now: at(18)).action == .allow)
    }

    @Test func aListWithTwoSchedulesBlocksWhileBothAreOpen() throws {
        let list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"), entries: [BlocklistEntry("ads.example.com")!])
        let morning = Schedule(name: "Morning", windows: [.init(start: 0, end: 12 * 60)])
        var configuration = RuleEngine.Configuration(rules: [], groups: [group], blocklists: [list])
        (configuration.schedules, configuration.listSchedules, configuration.listGroupSchedules) = ([office, morning], [list.id: office.id], [list.id: morning.id])
        #expect(ConfigurationValidator.problems(in: configuration).isEmpty)
        let engine = RuleEngine(try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(configuration)))
        #expect(engine.evaluate(request, now: at(10)).action == .deny)
        #expect(engine.evaluate(request, now: at(14)).action != .deny && engine.evaluate(request, now: at(4)).action != .deny)
        configuration.listGroupSchedules = [list.id: UUID()]
        #expect(!ConfigurationValidator.problems(in: configuration).isEmpty)
    }

    @Test func schedulesSurviveTheTripToTheFilterAndChangeTheFingerprint() throws {
        var rule = deny()
        rule.scheduleID = office.id
        var configuration = RuleEngine.Configuration(rules: [rule], groups: [group])
        configuration.schedules = [office]
        let decoded = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(configuration))
        #expect(decoded.schedules == [office])
        #expect(decoded.rules.first?.scheduleID == office.id)
        var other = configuration
        other.schedules[0].windows = []
        #expect(other.fingerprint != configuration.fingerprint)
    }

    @Test func aScheduledRuleNeitherCoversNorIsCovered() {
        var narrow = deny(RuleCondition(server: .host("ads.example.com")))
        var broad = deny(RuleCondition(server: .domain("example.com")))
        #expect(RuleAnalyzer.suggestions(rules: [narrow, broad], groups: [group]).contains { $0.ruleID == narrow.id })
        broad.scheduleID = office.id
        #expect(RuleAnalyzer.suggestions(rules: [narrow, broad], groups: [group]).isEmpty)
        broad.scheduleID = nil
        narrow.sectionScheduleID = office.id
        #expect(RuleAnalyzer.suggestions(rules: [narrow, broad], groups: [group]).isEmpty)
    }

    @Test func aScheduledRuleAboveDoesNotMakeAnotherUnreachable() {
        var first = deny()
        first.scheduleID = office.id
        let second = deny(RuleCondition(server: .host("ads.example.com")))
        #expect(RuleAnalyzer.unreachable(rules: [first, second], groups: [group], order: [first.id, second.id]).isEmpty)
    }

    @Test func aFileWithSchedulesIsRefusedByReadersThatWouldIgnoreThem() throws {
        var rule = deny()
        rule.scheduleID = office.id
        let archive = RulesArchive(groups: [group], rules: [rule], schedules: [office])
        #expect(archive.version == 3)
        let decoded = try RulesArchive.decode(archive.encoded())
        #expect(decoded.schedules == [office])
        #expect(RulesArchive(groups: [group], rules: [deny()]).version == 1)
    }
}
