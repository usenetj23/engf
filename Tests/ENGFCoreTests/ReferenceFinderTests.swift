import Foundation
import Testing
@testable import ENGFCore

@Suite("Where used") struct ReferenceFinderTests {
    private let group = RuleGroup(name: "Mine")

    private func rule(_ name: String, _ condition: RuleCondition = RuleCondition(), schedule: UUID? = nil,
                      extras: RuleExtras? = nil, exception: UUID? = nil) -> Rule {
        Rule(name: name, action: .allow, condition: condition, groupID: group.id, exceptionForBlocklistID: exception,
             extras: extras, scheduleID: schedule)
    }

    @Test func hostPortAndAppGroupsAreFoundInRuleConditionsAndExtras() {
        let host = UUID(), port = UUID(), apps = UUID()
        let rules = [
            rule("A", RuleCondition(server: .group(host))),
            rule("B", RuleCondition(port: .group(port))),
            rule("C", RuleCondition(app: .group(apps))),
            rule("D", extras: RuleExtras(hostGroupID: host, appGroupID: apps)),
            rule("E"),
        ]
        let hostFound = ReferenceFinder.references(to: .hostGroup(host), rules: rules)
        #expect(hostFound.map(\.holderName) == ["A", "D"])
        #expect(hostFound.map(\.detail) == ["server", "adds the server to the group"])
        #expect(ReferenceFinder.references(to: .portGroup(port), rules: rules).map(\.holderName) == ["B"])
        #expect(ReferenceFinder.references(to: .appGroup(apps), rules: rules).map(\.holderName) == ["C", "D"])
        #expect(ReferenceFinder.references(to: .hostGroup(UUID()), rules: rules).isEmpty)
    }

    @Test func scheduleIsFoundInRulesApplicationGroupsAndProfiles() {
        let schedule = UUID()
        let rules = [rule("Timed", schedule: schedule), rule("Plain")]
        let apps = [AppGroup(name: "Chat", scheduleID: schedule), AppGroup(name: "Other")]
        let profiles = [Profile(name: "Work"), { var p = Profile(name: "Night"); p.scheduleID = schedule; return p }()]
        let found = ReferenceFinder.references(to: .schedule(schedule), rules: rules, appGroups: apps, profiles: profiles)
        #expect(found.map(\.holderName) == ["Timed", "Chat", "Night"])
        #expect(found.first?.ruleID == rules[0].id)
        #expect(found.last?.ruleID == nil)
    }

    @Test func ruleGroupAndBlocklistAreFoundInRulesAndProfiles() {
        let list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"))
        let rules = [rule("Except", exception: list.id), rule("Other")]
        let profile = Profile(name: "Home", enabledGroupIDs: [group.id], enabledBlocklistIDs: [list.id])
        let listFound = ReferenceFinder.references(to: .blocklist(list.id), rules: rules, profiles: [profile])
        #expect(listFound.map(\.holderName) == ["Except", "Home"])
        let groupFound = ReferenceFinder.references(to: .ruleGroup(group.id), rules: rules, profiles: [profile])
        #expect(groupFound.count == 3)
    }

    @Test func profileIsFoundInTheCallSetting() {
        let profile = Profile(name: "Calls")
        var settings = AppSettings()
        #expect(ReferenceFinder.references(to: .profile(profile.id), rules: [], settings: settings).isEmpty)
        settings.callProfileID = profile.id
        #expect(ReferenceFinder.references(to: .profile(profile.id), rules: [], settings: settings).count == 1)
    }
}
