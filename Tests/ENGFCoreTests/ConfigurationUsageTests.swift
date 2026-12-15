import Testing
import Foundation
@testable import ENGFCore

@Suite("Configuration usage") struct ConfigurationUsageTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let group = UUID()

    private func gather(settings: AppSettings = AppSettings(), rules: [Rule] = [], profiles: [Profile] = [],
                        schedules: [Schedule] = [], blocklists: [Blocklist] = []) -> ConfigurationUsage {
        ConfigurationUsage.gather(settings: settings, rules: rules, profiles: profiles, schedules: schedules,
                                  blocklists: blocklists, appGroups: [], now: now)
    }

    @Test func emptySetupUsesNothing() {
        let usage = gather()
        #expect(usage.limitedApps.isEmpty && usage.routedRules.isEmpty && usage.autoBlockRules.isEmpty
                && usage.rateBlockRules.isEmpty && usage.lists.isEmpty && usage.schedules.isEmpty && usage.inspectionDropRules == 0)
    }

    @Test func limitsAndRoutesAreListed() {
        var settings = AppSettings()
        let app = AppRef(name: "Backup", bundleID: "com.example.backup")
        settings.appLimits = [AppLimit(appID: "a", app: app, dailyBytes: 1_000_000_000),
                              AppLimit(appID: "b", app: AppRef(name: "Empty", bundleID: "com.example.empty"))]
        var routed = Rule(name: "Via proxy", action: .allow, condition: RuleCondition(app: .any), groupID: group)
        routed.routeVia = .socks5(host: "127.0.0.1", port: 1080)
        let plain = Rule(name: "Plain", action: .allow, condition: RuleCondition(app: .any), groupID: group)
        let usage = gather(settings: settings, rules: [plain, routed])
        #expect(usage.limitedApps.map(\.app.name) == ["Backup"])
        #expect(usage.routedRules.map(\.name) == ["Via proxy"])
        #expect(ConfigurationUsage.limitSummary(usage.limitedApps[0]).hasSuffix("a day"))
    }

    @Test func dropRulesCountOnlyWhenTheReadyRuleIsOn() {
        var settings = AppSettings()
        let sids = PacketRuleCatalog.all.map(\.sid)
        settings.inspectionCatalogRules = [sids[0], sids[1]]
        settings.inspectionDropRules = [sids[1], 3]
        let usage = gather(settings: settings)
        #expect(usage.inspectionRulesOn == 2 && usage.inspectionDropRules == 1)
    }

    @Test func temporaryBlocksAreFoundByNameAndExpire() {
        func block(_ name: String, until: Date) -> Rule {
            Rule(name: name, action: .deny, condition: RuleCondition(app: .any), lifetime: .until(until), groupID: group)
        }
        let live = block(ConfigurationUsage.autoBlockNamePrefix + "203.0.113.5 (Port scan)", until: now.addingTimeInterval(60))
        let expired = block(ConfigurationUsage.autoBlockNamePrefix + "203.0.113.6 (Port scan)", until: now.addingTimeInterval(-60))
        let rate = block(ConfigurationUsage.rateBlockNamePrefix + "Backup", until: now.addingTimeInterval(60))
        let usage = gather(rules: [live, expired, rate])
        #expect(usage.autoBlockRules.map(\.id) == [live.id] && usage.rateBlockRules.map(\.id) == [rate.id])
    }

    @Test func listsAndSchedulesCarryTheirReferences() {
        let list = Blocklist(name: "Ads", source: .imported(path: "/x"), isEnabled: false)
        var exception = Rule(name: "Allow one", action: .allow, condition: RuleCondition(app: .any), groupID: group)
        exception.exceptionForBlocklistID = list.id
        let schedule = Schedule(name: "Night")
        let unused = Schedule(name: "Unused")
        var scheduled = Rule(name: "Nightly", action: .deny, condition: RuleCondition(app: .any), groupID: group)
        scheduled.scheduleID = schedule.id
        let usage = gather(rules: [exception, scheduled], schedules: [schedule, unused], blocklists: [list])
        #expect(usage.lists.count == 1 && usage.lists[0].references.map(\.holderName) == ["Allow one"])
        #expect(usage.schedules.map(\.schedule.name) == ["Night"] && usage.schedules[0].references.first?.ruleID == scheduled.id)
    }

    @Test func rateSummaryNamesLimitWindowAndMode() {
        #expect(ConfigurationUsage.rateSummary(ConnectionRatePolicy()) == "Off")
        let policy = ConnectionRatePolicy(mode: .block, maxConnections: 300, windowSeconds: 60, detectsScans: true)
        #expect(ConfigurationUsage.rateSummary(policy) == "Limit 300 per 60 s, Block, Scans detected")
    }
}
