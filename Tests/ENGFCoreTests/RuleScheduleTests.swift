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

    @Test func aScheduleThatNoLongerExistsLoosensNothing() {
        let gone = UUID()
        func decided(_ rule: Rule, mode: OperatingMode, appGroups: [AppGroup] = []) -> RuleAction {
            var configuration = RuleEngine.Configuration(rules: [rule], groups: [group], appGroups: appGroups, mode: mode)
            configuration.schedules = [office]
            return RuleEngine(configuration).evaluate(request, now: at(10)).action
        }
        let tools = AppGroup(name: "Tools", members: [AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path)], tags: ["tools"])
        var scheduled = tools
        scheduled.scheduleID = gone
        for (action, mode, isStrict) in [(RuleAction.deny, OperatingMode.silentAllow, true), (.ask, .silentAllow, false), (.ask, .silentDeny, false), (.allow, .silentDeny, false)] {
            let without = decided(Rule(action: .allow, condition: RuleCondition(), isEnabled: false, groupID: group.id), mode: mode)
            let expected = isStrict ? action : without
            var own = Rule(action: action, condition: RuleCondition(), groupID: group.id), section = own
            own.scheduleID = gone
            section.sectionScheduleID = gone
            #expect(decided(own, mode: mode) == expected && decided(section, mode: mode) == expected, "\(action)")
            for app in [AppMatcher.group(tools.id), .tag("tools")] {
                let rule = Rule(action: action, condition: RuleCondition(app: app), groupID: group.id)
                #expect(decided(rule, mode: mode, appGroups: [tools]) == action, "\(action)")
                #expect(decided(rule, mode: mode, appGroups: [scheduled]) == expected, "\(action) \(app)")
            }
        }
        let list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"), entries: [BlocklistEntry("ads.example.com")!])
        #expect(engine([], blocklists: [list], schedules: [office], listSchedules: [list.id: gone]).evaluate(request, now: at(18)).action == .deny)
    }

    @Test func anAllowThroughAVPNStaysWithoutItsSchedule() {
        var rule = Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
        (rule.scheduleID, rule.scheduledAction) = (UUID(), .ask)
        func decided(_ rule: Rule) -> RuleAction { engine([rule], schedules: [office]).evaluate(request, now: at(10)).action }
        #expect(decided(rule) == .ask)
        rule.routeVia = .vpn(serviceID: nil)
        #expect(decided(rule) == .allow)
        (rule.routeVia, rule.routeIfUnavailable) = (.interface(name: "en7"), .block)
        #expect(decided(rule) == .allow)
        rule.scheduledAction = .deny
        #expect(decided(rule) == .deny)
    }

    @Test func anAskWithoutItsScheduleTakesThePlaceOfNoDeny() {
        var ask = Rule(action: .ask, condition: RuleCondition(server: .host("ads.example.com")), groupID: group.id)
        for schedule in [\Rule.scheduleID, \Rule.sectionScheduleID] {
            ask[keyPath: schedule] = UUID()
            for (rules, mode) in [([ask], OperatingMode.silentDeny), ([ask, deny()], .silentAllow)] {
                var configuration = RuleEngine.Configuration(rules: rules, groups: [group], mode: mode)
                configuration.schedules = [office]
                #expect(RuleEngine(configuration).evaluate(request, now: at(10)).action == .deny, "\(mode)")
            }
            ask[keyPath: schedule] = nil
        }
    }

    @Test func ofTwoActionsTheStricterHoldsWithoutTheSchedule() {
        for (own, during) in [(RuleAction.allow, RuleAction.deny), (.deny, .allow), (.ask, .deny), (.deny, .ask)] {
            var rule = Rule(action: own, condition: RuleCondition(), groupID: group.id)
            rule.scheduleID = UUID()
            rule.scheduledAction = during
            #expect(engine([rule], schedules: []).evaluate(request, now: at(10)).action == .deny, "\(own) \(during)")
        }
    }

    @Test func aMissingGroupMatchesNothingAndHoldsTheUpdateBack() {
        let gone = UUID()
        for condition in [RuleCondition(app: .group(gone)), RuleCondition(server: .group(gone)), RuleCondition(port: .group(gone))] {
            let rule = deny(condition)
            #expect(engine([rule], schedules: []).evaluate(request, now: at(10)).action == .allow)
            #expect(!ConfigurationValidator.problems(in: RuleEngine.Configuration(rules: [rule], groups: [group])).isEmpty)
        }
    }

    @Test func theMarkSaysWhatARuleUnderAMissingScheduleDoes() {
        for (action, during, text) in [(RuleAction.allow, RuleAction?.none, "does nothing"), (.ask, nil, "does nothing"), (.ask, .allow, "does nothing"), (.deny, nil, "only blocks"), (.allow, .deny, "only blocks"), (.deny, .allow, "only blocks")] {
            var rule = Rule(action: action, condition: RuleCondition(), groupID: group.id)
            rule.sectionScheduleID = UUID()
            (rule.scheduleID, rule.scheduledAction) = (during == nil ? nil : office.id, during)
            var configuration = RuleEngine.Configuration(rules: [rule], groups: [group])
            configuration.schedules = [office]
            let found = ConfigurationValidator.check(configuration)
            #expect(found.count == 1 && found.allSatisfy { !$0.holdsBack } && found[0].text.contains(text), "\(found)")
        }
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
        let decoded = try RulesArchive.decode(archive.encoded())
        #expect(decoded.version == 3 && decoded.schedules == [office])
        #expect(try RulesArchive.decode(RulesArchive(groups: [group], rules: [deny()]).encoded()).version == 1)
    }
}
