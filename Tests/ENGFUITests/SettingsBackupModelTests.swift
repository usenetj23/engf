import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Restoring a backup in the app") struct SettingsBackupModelTests {
    @Test func nothingFromMemoryOverwritesWhatWasRestored() async throws {
        let source = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        source.bootstrapDefaults()
        let wanted = try #require(source.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: source.groups[0].id)))
        let backup = try SettingsBackup.decode(try await source.backupData())

        let store = try Store(location: .memory)
        let target = AppModel(store: store, evaluator: CachedRuleEvaluator())
        target.bootstrapDefaults()
        try await target.restoreBackup(backup)
        _ = target.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.browser.ref())), groupID: target.groups[0].id))
        await target.flushPersistence()
        #expect(try await store.loadSnapshot().rules.map(\.id) == [wanted.id])
    }

    @Test func aProgramHeldForItsReportStaysHeldOnAnotherMac() async throws {
        let app = AppIdentity(name: "Fresh", bundleID: "com.example.fresh", path: "/bin/ls", signing: .developer("Example", team: "ABCDE12345"))
        let source = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        source.bootstrapDefaults()
        source.isLoaded = true
        source.updateSettings { $0.newAppReportDays = 1; $0.newAppsHeld = true; $0.ruleSyncID = "first" }
        source.handle(.opened(T.flow(app, host: "api.fresh.example", ip: "203.0.113.1")))
        source.refreshConnections()
        source.finishNewAppWatches(now: Date().addingTimeInterval(2 * 86_400))
        let hold = try #require(source.rules.first)
        let backup = try SettingsBackup.decode(try await source.backupData())

        let store = try Store(location: .memory)
        let old = AppModel(store: store, evaluator: CachedRuleEvaluator())
        old.bootstrapDefaults()
        try await old.restoreBackup(backup)
        let target = AppModel(store: store, evaluator: CachedRuleEvaluator())
        await target.start()
        #expect(target.newApps.watches.map(\.ruleID) == [hold.id] && target.newApps.watches.first?.isReady == true)
        #expect(target.evaluate(ConnectionRequest(app: app, host: "api.fresh.example", ip: "203.0.113.1", port: 443))?.action == .deny)
        await target.stop()
    }

    @Test func theQuestionNamesALooserProfile() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.bootstrapDefaults()
        let quiet = Profile(name: "Quiet", mode: .silentAllow)
        model.profiles.append(quiet)
        var backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: model.profiles, blocklists: [], settings: model.settings,
                                    values: [StoreKey.activeProfileID: try #require(model.activeProfileID).uuidString])
        #expect(model.whatRestoreWeakens(backup, takingEverything: false).isEmpty)
        backup.values[StoreKey.activeProfileID] = quiet.id.uuidString
        #expect(model.whatRestoreWeakens(backup, takingEverything: false) == ["switching to the looser profile Quiet"])
        var asked: [String] = []
        model.confirmControlRestore = { _, changes, _, _ in asked = changes; return .refused }
        #expect(await !model.confirmsControlRestore(backup, changing: try model.controlRestoreLines(backup), on: try model.freshTicket()))
        #expect(asked.contains("switching to the looser profile Quiet") && asked.contains("Then: \(OperatingMode.silentAllow.title)"), "\(asked)")

        backup.profiles = [quiet]
        for values in [[:], [StoreKey.activeProfileID: UUID().uuidString]] {
            backup.values = values
            #expect(model.whatRestoreWeakens(backup, takingEverything: false) == ["switching to the looser profile Quiet"])
        }
        backup.profiles = model.profiles

        backup.values = [StoreKey.detectionPolicies: #"{"malware":{"priority":"info","block":"none","notify":false,"webhook":false}}"#]
        #expect(model.whatRestoreWeakens(backup, takingEverything: true) == ["weaker answers to findings"])
    }

    @Test func theQuestionNamesALooserProfileThatCanTakeOver() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.bootstrapDefaults()
        let strict = Profile(name: "Strict", mode: .silentDeny, wifiNetworks: ["Home"], sortOrder: 0)
        let quiet = Profile(name: "Quiet", mode: .silentAllow, isFallback: true, sortOrder: 1)
        model.profiles = [strict, quiet]
        model.activeProfileID = strict.id
        let same = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: model.profiles, blocklists: [], settings: model.settings,
                                  values: [StoreKey.activeProfileID: strict.id.uuidString])
        #expect(model.whatRestoreWeakens(same, takingEverything: false).isEmpty)
        let named = ["the looser profile Quiet switching on by itself"]

        var moved = same
        moved.profiles[0].wifiNetworks = []
        let gone = "the stricter profile Strict not switching on as it does now"
        #expect(model.whatRestoreWeakens(moved, takingEverything: false) == named + [gone])
        #expect(model.whatRestoreWeakens(moved, takingEverything: true) == named + [gone])
        var manual = moved
        manual.profiles[1].isFallback = false
        model.profiles[1].isFallback = false
        #expect(!model.whatRestoreWeakens(manual, takingEverything: false).contains(named[0]), "nothing switches it on")
        model.profiles[1].isFallback = true
        var scheduled = same
        scheduled.values[StoreKey.schedules] = String(decoding: try JSONEncoder().encode([Schedule(name: "Night")]), as: UTF8.self)
        #expect(model.whatRestoreWeakens(scheduled, takingEverything: false) == named)
        var renamed = same
        renamed.profiles[0].name = "Stricter"
        #expect(model.whatRestoreWeakens(renamed, takingEverything: false).isEmpty)

        model.settings.switchProfilesAutomatically = false
        #expect(model.whatRestoreWeakens(same, takingEverything: false) == ["automatic profile switching"] + named)

        model.settings.switchProfilesAutomatically = true
        let elsewhere = Profile(name: "Elsewhere", mode: .silentAllow, wifiNetworks: ["Home"], sortOrder: 2, machineID: "another-mac")
        var others = same
        others.profiles[1].mode = .alert
        others.profiles.append(elsewhere)
        #expect(model.whatRestoreWeakens(others, takingEverything: false).isEmpty)

        let manual2 = Profile(name: "Manual", mode: .silentAllow, sortOrder: 0)
        let base = Profile(name: "Base", mode: .silentDeny, isFallback: true, sortOrder: 1)
        model.profiles = [manual2, base]
        model.activeProfileID = base.id
        var none = same
        none.profiles = model.profiles
        none.values = [StoreKey.activeProfileID: base.id.uuidString]
        #expect(model.whatRestoreWeakens(none, takingEverything: false).isEmpty)
        none.profiles[1].isFallback = false
        #expect(model.whatRestoreWeakens(none, takingEverything: false) == ["the looser profile Manual switching on by itself"])
        #expect(AppModel.withSingleFallback(none.profiles).map(\.isFallback) == [true, false])
        model.activeProfileID = strict.id

        model.settings.switchProfilesAutomatically = true
        model.profiles = moved.profiles
        model.networkChanged(NetworkContext(ssid: "Home"))
        #expect(model.activeProfileID == quiet.id)
    }

    @Test func theQuestionNamesWhatAnOrdinaryProfileOpens() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.bootstrapDefaults()
        let list = Blocklist(name: "Ads", source: .imported(path: "/tmp/ads.txt"))
        model.blocklists = [list]
        var home = Profile(name: "Home", mode: .silentDeny, incomingDefault: .deny, isFallback: true, enabledBlocklistIDs: [list.id])
        home.trustsLocalNetwork = false
        model.profiles = [home]
        model.activeProfileID = home.id
        func named(_ lists: [Blocklist]? = nil, _ change: (inout Profile) -> Void) -> [String] {
            var theirs = home
            change(&theirs)
            let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [theirs], blocklists: lists ?? [list], settings: model.settings,
                                        values: [StoreKey.activeProfileID: theirs.id.uuidString])
            return model.whatRestoreWeakens(backup, takingEverything: false)
        }
        #expect(named { $0.name = "Same" }.isEmpty)
        #expect(named { $0.incomingDefault = .allow } == ["the profile Home with incoming connections allowed"])
        #expect(named { $0.mode = .alert } == ["the profile Home with Alert Mode instead of Silent Deny"])
        #expect(named { $0.trustsLocalNetwork = nil } == ["the profile Home with incoming connections from the local network"])
        #expect(named { $0.enabledBlocklistIDs = [] } == ["the profile Home with fewer blocklists (1)"])
        var off = list
        off.isEnabled = false
        for lists in [[], [off]] { #expect(named(lists) { _ in } == ["the profile Home with fewer blocklists (1)"]) }
        #expect(named { $0.id = UUID(); $0.incomingDefault = .allow } == ["switching to the profile Home with incoming connections allowed"])
        #expect(named { $0.id = UUID() }.isEmpty)

        model.profiles[0].incomingDefault = .allow
        model.profiles[0].mode = .alert
        #expect(named { _ in }.isEmpty)
        home.mode = .silentAllow
        model.profiles = [home]
        #expect(named { _ in }.isEmpty)
        #expect(named([]) { _ in } == ["the profile Home with fewer blocklists (1)"])
    }

    @Test func theQuestionNamesWhatTheRestOfTheFileWeakens() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.bootstrapDefaults()
        let list = Blocklist(name: "Ads", source: .imported(path: "/tmp/ads.txt"))
        model.blocklists = [list]
        let blocks = RuleGroup(name: "Blocks"), group = try #require(model.groups.first)
        model.groups.append(blocks)
        let deny = Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: blocks.id)
        model.profiles[0].enabledGroupIDs = [group.id, blocks.id]
        model.profiles[0].enabledBlocklistIDs = [list.id]
        let away = Profile(name: "Away", mode: .silentDeny, wifiNetworks: ["Cafe"], enabledGroupIDs: [group.id, blocks.id], enabledBlocklistIDs: [list.id], sortOrder: 1)
        model.profiles.append(away)
        let section = RuleSeparator(name: "Lists", color: .blue, members: [list.id])
        model.ruleSeparators = [section]
        let alert = CustomAlertRule(title: "Odd port", severity: .critical, clauses: [CustomRuleClause(field: .remotePort, op: .equals, values: ["4444"])])
        model.replaceCustomRulesFromEditor(CustomAlertRuleSet([alert]))
        let hosts = HostsProfile(name: "Mine", content: "0.0.0.0 ads.example", isEnabled: true)
        model.hostsProfiles = [hosts]
        func json(_ value: some Encodable) throws -> String { String(decoding: try JSONEncoder().encode(value), as: UTF8.self) }
        let same = SettingsBackup(groups: model.groups, rules: [deny], appGroups: [], profiles: model.profiles, blocklists: [list], settings: model.settings, values: [
            StoreKey.activeProfileID: try #require(model.activeProfileID).uuidString, StoreKey.ruleSeparators: try json([section]),
            StoreKey.customAlertRules: try CustomAlertRuleJSON.exportRules([alert]), StoreKey.hostsProfiles: try json([hosts]), StoreKey.evaluationOrder: "",
        ])
        func named(everything: Bool = false, _ change: (inout SettingsBackup) throws -> Void) rethrows -> [String] {
            var backup = same
            try change(&backup)
            return model.whatRestoreWeakens(backup, takingEverything: everything)
        }
        #expect(named { _ in }.isEmpty && named(everything: true) { _ in }.isEmpty)

        let name = model.profiles[0].name
        let fewer = ["the profile \(name) with fewer blocklists (1)", "the profile Away with fewer blocklists (1)"]
        #expect(named { $0.blocklists[0].scope = .browsersOnly } == fewer)
        #expect(named { $0.blocklists[0].machineID = "another-mac" } == fewer)
        var closed = section
        closed.isOff = true
        #expect(try named { $0.values[StoreKey.ruleSeparators] = try json([closed]) } == fewer + ["rule sections switched off (1)"])
        let other = { (members: Set<UUID>) in var new = RuleSeparator(name: "New", color: .red, members: members); new.isOff = true; return new }
        #expect(try named { $0.values[StoreKey.ruleSeparators] = try json([section, other([UUID()])]) }.isEmpty)
        #expect(try named { $0.values[StoreKey.ruleSeparators] = try json([section, other([blocks.id])]) } == ["rule sections switched off (1)"])
        closed.isOff = nil
        closed.scheduleID = UUID()
        #expect(try named { $0.values[StoreKey.ruleSeparators] = try json([closed]) } == fewer)
        #expect(named { $0.profiles[0].enabledGroupIDs = [group.id] } == ["the profile \(name) with other rule groups"])

        for change: (inout RuleGroup) -> Void in [{ $0.isEnabled = false }, { $0.machineID = "another-mac" }] {
            #expect(named { change(&$0.groups[1]) } == ["rule groups switched off (1)"])
        }

        let gone = ["the stricter profile Away not switching on as it does now"]
        #expect(named { $0.profiles.removeLast() } == gone)
        #expect(named { $0.profiles[1].wifiNetworks = [] } == gone)
        #expect(named { $0.profiles.append(Profile(name: "Soft", wifiNetworks: ["Cafe"], enabledGroupIDs: away.enabledGroupIDs, enabledBlocklistIDs: [list.id])) } == gone)
        #expect(named { $0.profiles.append(Profile(name: "Later", wifiNetworks: ["Cafe"], enabledGroupIDs: away.enabledGroupIDs, enabledBlocklistIDs: [list.id], sortOrder: 9)) }.isEmpty)
        for change: (inout Profile) -> Void in [{ $0.scheduleID = UUID() }, { $0.activatesAtDailyBytes = 1 }, { $0.activatesWithoutVPN = true }] {
            var soft = Profile(name: "Soft", enabledGroupIDs: away.enabledGroupIDs, enabledBlocklistIDs: [list.id], sortOrder: 9)
            change(&soft)
            #expect(named { $0.profiles.append(soft) } == gone)
        }
        let night = Schedule(name: "Night", windows: [Schedule.Window(start: 0, end: 600)])
        model.put(schedules: [night])
        model.profiles[1].scheduleID = night.id
        let scheduled = model.profiles
        #expect(try named { $0.profiles = scheduled; $0.values[StoreKey.schedules] = try json([night]) }.isEmpty)
        var short = night
        short.windows[0].end = 1
        for theirs in [[short], []] { #expect(try named { $0.profiles = scheduled; $0.values[StoreKey.schedules] = try json(theirs) } == gone) }
        model.put(schedules: [])
        model.profiles[1].scheduleID = nil

        #expect(try named { $0.values[StoreKey.evaluationOrder] = try json([deny.id]) } == ["rules top to bottom instead of by precedence"])
        for change: (inout CustomAlertRule) -> Void in [{ $0.severity = .info }, { $0.isEnabled = false }, { $0.clauses[0].values = ["1"] }] {
            var weaker = alert
            change(&weaker)
            #expect(try named { $0.values[StoreKey.customAlertRules] = try CustomAlertRuleJSON.exportRules([weaker]) } == ["fewer custom alert rules (1)"])
        }

        let theirs = HostsProfile(id: hosts.id, name: "Theirs", content: "203.0.113.6 bank.example", isEnabled: true)
        #expect(try named { $0.values[StoreKey.hostsProfiles] = try json([theirs]) }.isEmpty, "without a password this Mac's own stays")
        #expect(try named(everything: true) { $0.values[StoreKey.hostsProfiles] = try json([theirs]) } == ["the hosts file of the profile Theirs"])
        #expect(named(everything: true) { $0.values[StoreKey.hostsProfiles] = nil } == ["no hosts profile"])
    }
}
