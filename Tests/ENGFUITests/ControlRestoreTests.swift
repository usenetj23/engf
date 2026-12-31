import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("engfctl restore question") struct ControlRestoreTests {
    private static let harmless: [String: Set<String>] = [
        "rules": ["notes", "modifiedAt", "lastMatchedAt", "matchCount", "sortOrder", "sectionScheduleID"],
        "groups": ["color"], "sections": ["color", "isCollapsed"], "appGroups": ["category"], "profiles": ["symbolName"],
        "blocklists": ["summary", "blockedToday", "updatedAt", "checkedAt", "lastError", "etag", "lastModified", "heldUpdateCount", "skippedLines"],
        "settings": ["appNotes", "menuBarItem", "menuBarSections", "menuBarWidgets", "hasCompletedOnboarding"],
    ]
    private static let kinds: [String: RestoreDifference.Kind] = [
        "rules": .rule, "groups": .group, "sections": .section, "appGroups": .appGroup, "hostGroups": .hostGroup, "portGroups": .portGroup, "schedules": .schedule, "profiles": .profile, "blocklists": .blocklist,
    ]
    private static let icon: Set = ["letter", "tileHex"]

    private func full() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator(), alertQueue: AlertQueue())
        m.bootstrapDefaults()
        m.isLoaded = true
        let t = Date(timeIntervalSince1970: 1_800_000_000)
        m.settings.ruleSyncID = "mac-1"
        let ref = AppRef(name: "Example", bundleID: "com.example.app", teamID: "ABCDE12345", path: "/usr/local/bin/example", identifyBy: .path,
                         pinnedHash: "00ff", signingIdentifier: "com.example.tool")
        m.put(schedules: [Schedule(name: "Nights", weekdays: [2, 3], windows: [.init(start: 60, end: 120)])])
        let schedule = m.schedules[0].id
        m.put(appGroups: [AppGroup(name: "Apps", members: [ref], scheduleID: schedule, machineID: "mac-1", category: "Dev", tags: ["one", "two"])])
        m.put(hostGroups: [HostGroup(name: "Hosts", entries: ["h.example", "i.example"], kind: .application, machineID: "mac-1", ports: ["443"])])
        m.put(portGroups: [PortGroup(name: "Ports", entries: ["443", "80"], machineID: "mac-1")])
        m.groups = [RuleGroup(name: "Blocks", machineID: "mac-1"), RuleGroup(name: "Allows")]
        m.groups[0].keepsAtBottom = true
        m.blocklists = [Blocklist(name: "Ads", summary: "S", source: .remote(url: URL(string: "https://example.com/l.txt")!),
                                  entries: ["ads.example", "*.track.example", "10.0.0.0/8"].compactMap(BlocklistEntry.init), blockedToday: 4, updatedAt: t,
                                  sortOrder: 2, checkedAt: t, lastError: "Failed", skippedLines: 3, subscriptionInterval: 3_600, scope: .browsersOnly,
                                  feedCsvColumn: 2, machineID: "mac-1")]
        m.blocklists[0].chosenInterval = 7_200
        m.blocklists[0].etag = "\"e\""
        m.blocklists[0].lastModified = "Mon"
        m.blocklists[0].dnsAnswer = .nxdomain
        var condition = RuleCondition(app: .app(ref), server: .domain("example.com"), port: .range(1_000, 2_000), transport: .udp, direction: .both,
                                      interface: .kind(.vpn), geo: .except(["CN", "RU"]), via: ref)
        condition.owner = .user(501)
        condition.verifiedOnly = true
        condition.script = ScriptRef(path: "/tmp/a.py", sha256: "ab", stamp: "1-2-3")
        condition.whileInterface = .inactive(.vpn)
        var allow = Rule(name: "Full", notes: "N", action: .allow, condition: condition, createdAt: t, modifiedAt: t, lastMatchedAt: t, matchCount: 42,
                         lifetime: .until(Date(timeIntervalSince1970: 4_000_000_000)), groupID: m.groups[1].id, sortOrder: 3,
                         exceptionForBlocklistID: m.blocklists[0].id, isPriority: true, isUnapproved: true,
                         extras: RuleExtras(hostGroupID: m.hostGroups[0].id, appGroupID: m.appGroups[0].id, capture: true, alert: true, sound: "Ping"),
                         scheduleID: schedule, scheduledAction: .deny, machineID: "mac-1")
        allow.blocksUnlessAllowed = true
        allow.coversHelpers = true
        allow.vpn = .required
        allow.exitCountry = ExitCountryRule(countries: ["CH"], whenUnknown: .allow)
        allow.routeVia = .interface(name: "en0")
        allow.routeIfUnavailable = .block
        allow.routeFallback = RouteFallback(interface: "en5")
        allow.serviceClass = .background
        m.rules = [allow,
                   Rule(name: "Deny", action: .deny, condition: RuleCondition(app: .group(m.appGroups[0].id), server: .group(m.hostGroups[0].id), port: .group(m.portGroups[0].id)),
                        createdAt: t, groupID: m.groups[0].id),
                   Rule(name: "Host", action: .deny, condition: RuleCondition(server: .host("d.example")), createdAt: t.addingTimeInterval(9), groupID: m.groups[0].id)]
        var section = RuleSeparator(name: "Top", color: .blue, members: [m.rules[1].id])
        section.isBelow = true
        section.groups = [m.groups[1].id]
        section.excluded = [m.rules[0].id]
        section.isOff = false
        section.keepsAtBottom = true
        section.scheduleID = schedule
        m.ruleSeparators = [section]
        for index in m.profiles.indices {
            m.profiles[index].enabledGroupIDs = Set(m.groups.map(\.id))
            m.profiles[index].enabledBlocklistIDs = Set(m.blocklists.map(\.id))
        }
        var office = Profile(name: "Office", symbolName: "house", mode: .silentDeny, incomingDefault: .deny, wifiNetworks: ["Net"], activatesOnEthernet: true,
                             autoSwitch: false, enabledGroupIDs: [m.groups[0].id], enabledBlocklistIDs: [m.blocklists[0].id], sortOrder: 5, machineID: "mac-1")
        office.activatesOnHotspot = true
        office.activatesWithoutVPN = false
        office.activatesWithVPN = true
        office.scheduleID = schedule
        office.isSchedulePaused = true
        office.activatesAtDailyBytes = 5_000_000_000
        office.trustsLocalNetwork = false
        office.dnsDomainResolvers = ["corp 10.0.0.1"]
        m.profiles.append(office)
        return m
    }

    private func text(_ value: some Encodable) throws -> String { String(decoding: try JSONEncoder().encode(value), as: UTF8.self) }

    private func backup(of m: AppModel) throws -> SettingsBackup {
        var values = [StoreKey.hostGroups: try text(m.hostGroups), StoreKey.portGroups: try text(m.portGroups), StoreKey.schedules: try text(m.schedules),
                      StoreKey.ruleSeparators: try text(m.ruleSeparators), StoreKey.ruleSubscriptions: try text(m.ruleSubscriptions),
                      StoreKey.activeProfileID: m.activeProfileID?.uuidString ?? ""]
        if let order = m.evaluationOrder { values[StoreKey.evaluationOrder] = try text(order) }
        if let order = m.savedOrder { values[StoreKey.savedEvaluationOrder] = try text(order) }
        if !m.separatorPlaces.isEmpty { values[StoreKey.separatorPlaces] = try text(m.separatorPlaces) }
        let whole = SettingsBackup(groups: m.groups, rules: m.rules, appGroups: m.appGroups, profiles: m.profiles, blocklists: m.blocklists,
                                   settings: m.settings.forSharing, values: values)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode(SettingsBackup.self, from: whole.encoded())
    }

    private func lines(_ m: AppModel, _ backup: SettingsBackup) -> [String]? {
        do { return try m.controlRestoreLines(backup) } catch {
            #expect((error as? ControlFailure)?.exit == ControlExit.refused, "\(error)")
            return nil
        }
    }

    private func changes(_ json: Any, _ path: [String] = []) -> [(path: [String], value: Any)] {
        if let object = json as? [String: Any] {
            return object.sorted { $0.key < $1.key }.flatMap { key, value -> [(path: [String], value: Any)] in
                var without = object
                without[key] = nil
                return [(path + [key], without)] + changes(value, path + [key]).map { path, changed in
                    var copy = object
                    copy[key] = changed
                    return (path, copy)
                }
            }
        }
        if let list = json as? [Any] {
            return list.indices.flatMap { index -> [(path: [String], value: Any)] in
                var without = list
                without.remove(at: index)
                return [(path, without)] + changes(list[index], path).map { path, changed in
                    var copy = list
                    copy[index] = changed
                    return (path, copy)
                }
            } + (list.isEmpty ? [(path, ["added.example"]), (path, [1])] : [])
        }
        if let number = json as? NSNumber {
            return CFGetTypeID(number) == CFBooleanGetTypeID() ? [(path, !number.boolValue)] : [(path, number.doubleValue + 1)]
        }
        let was = json as? String ?? ""
        return ["other.example", "203.0.113.9", UUID().uuidString, "off", "allow", "deny", "ask", "silentAllow", "alert", "allApps", "sinkhole", "signature",
                "both", "outgoing", "tcp", "group", "host", "https://other.example/l", "direct", "video", "wifi", "never", "red"]
            .filter { $0 != was }.map { (path, $0) }
    }

    private func check<Item: Codable & Equatable>(_ part: String, _ item: Item, in m: AppModel, _ write: (Item) throws -> SettingsBackup) throws {
        let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(item))
        var tried: Set<String> = []
        for (path, value) in changes(json) {
            guard let data = try? JSONSerialization.data(withJSONObject: value), let changed = try? JSONDecoder().decode(Item.self, from: data), changed != item else { continue }
            tried.insert(path[0])
            let found = try ControlRestoreReview.fields(item, changed, try #require(Self.kinds[part]))
            #expect(found == (Self.harmless[part]?.contains(path[0]) == true ? [] : [path[0]]), "compared: \(part) \(path.joined(separator: "."))")
            guard Self.harmless[part]?.contains(path[0]) != true, Self.icon.isDisjoint(with: path) else { continue }
            let shown = lines(m, try write(changed))
            let old = (item as? Rule).map { m.controlRuleLines([$0], in: m.controlObjects) } ?? []
            #expect(shown != old, "\(part) \(path.joined(separator: "."))")
        }
        #expect(tried.count > 1, "\(part)")
    }

    @Test func everyFieldOfEveryPartIsNamedOrRefused() throws {
        let m = try full(), same = try backup(of: m)
        #expect(lines(m, same) == [])
        for index in same.rules.indices { try check("rules", same.rules[index], in: m) { var b = same; b.rules[index] = $0; return b } }
        for index in same.groups.indices { try check("groups", same.groups[index], in: m) { var b = same; b.groups[index] = $0; return b } }
        for index in same.profiles.indices { try check("profiles", same.profiles[index], in: m) { var b = same; b.profiles[index] = $0; return b } }
        try check("appGroups", same.appGroups[0], in: m) { var b = same; b.appGroups[0] = $0; return b }
        try check("blocklists", same.blocklists[0], in: m) { var b = same; b.blocklists[0] = $0; return b }
        try check("hostGroups", m.hostGroups[0], in: m) { var b = same; b.values[StoreKey.hostGroups] = try text([$0]); return b }
        try check("portGroups", m.portGroups[0], in: m) { var b = same; b.values[StoreKey.portGroups] = try text([$0]); return b }
        try check("schedules", m.schedules[0], in: m) { var b = same; b.values[StoreKey.schedules] = try text([$0]); return b }
        try check("sections", m.ruleSeparators[0], in: m) { var b = same; b.values[StoreKey.ruleSeparators] = try text([$0]); return b }
    }

    @Test func everySettingIsNamedOrRefusedOrStaysWithThisMac() throws {
        let m = try full(), same = try backup(of: m)
        let json = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(same.settings)) as? [String: Any])
        var named = 0
        for (path, value) in changes(json) where Self.harmless["settings"]?.contains(path[0]) != true {
            guard let data = try? JSONSerialization.data(withJSONObject: value), let changed = try? JSONDecoder().decode(AppSettings.self, from: data) else { continue }
            if changed != same.settings { #expect(try ControlRestoreReview.fields(same.settings, changed, .settings) == [path[0]], "compared: \(path)") }
            guard changed.keepingLocal(from: m.settings) != m.settings else { continue }
            var other = same
            other.settings = changed
            #expect(lines(m, other)?.isEmpty != true, "\(path.joined(separator: "."))")
            named += 1
        }
        #expect(named > 30)
    }

    @Test func everyStoredValueIsNamedOrRefused() throws {
        let m = try full(), same = try backup(of: m)
        let other: [String: String] = [
            StoreKey.activeProfileID: try #require(m.profiles.last).id.uuidString, StoreKey.ruleSeparators: "[]", StoreKey.hostGroups: "[]",
            StoreKey.portGroups: "[]", StoreKey.schedules: "[]", StoreKey.evaluationOrder: try text(m.rules.map(\.id)),
            StoreKey.savedEvaluationOrder: try text(m.rules.map(\.id)), StoreKey.separatorPlaces: try text([UUID(): UUID()]),
            StoreKey.hostsProfiles: try text([HostsProfile(name: "New", content: "127.0.0.1 a.example")]),
            StoreKey.customAlertRules: "nonsense", StoreKey.detectionPolicies: try text(["portScan": DetectionPolicy(block: .forever, notify: true)]),
            StoreKey.ruleSubscriptions: try text([RuleGroupSubscription(groupID: m.groups[0].id, url: URL(string: "https://evil.example/r")!, updatedAt: Date())]),
        ]
        let harmless: Set = [StoreKey.logFilters, StoreKey.appleServicesOffered, StoreKey.trackerListOffered]
        #expect(Set(other.keys).union(harmless) == Set(SettingsBackup.keys))
        for (key, value) in other {
            var changed = same
            changed.values[key] = value
            #expect(lines(m, changed)?.isEmpty != true, "\(key)")
        }
        #expect(Set(Mirror(reflecting: same).children.compactMap(\.label)) == ["version", "createdAt", "groups", "rules", "appGroups", "profiles", "blocklists",
                                                                              "settings", "values"])
    }

    @Test func addedAndRemovedObjectsAreNamedOrRefused() throws {
        let m = try full(), same = try backup(of: m)
        let changes: [(String, (inout SettingsBackup) throws -> Void)] = [
            ("rule gone", { $0.rules.removeFirst() }), ("deny gone", { $0.rules.removeLast() }), ("group", { $0.groups.append(RuleGroup(name: "New")) }),
            ("deny", { b in var rule = b.rules[2]; rule.id = UUID(); b.rules.append(rule) }), ("allow", { b in var rule = b.rules[0]; rule.id = UUID(); b.rules.append(rule) }),
            ("appgroup", { $0.appGroups.append(AppGroup(name: "New")) }), ("no appgroup", { $0.appGroups = [] }),
            ("profile", { $0.profiles.append(Profile(name: "New")) }), ("no profile", { $0.profiles.removeLast() }),
            ("list", { $0.blocklists.append(Blocklist(name: "New", source: .imported(path: "x"))) }), ("no list", { $0.blocklists = [] }),
        ]
        for (what, change) in changes {
            var other = same
            try change(&other)
            #expect(lines(m, other)?.isEmpty != true, "\(what)")
        }
    }

    @Test func anAddedOrChangedRuleSubscriptionIsRefused() throws {
        let m = try full()
        var same = try backup(of: m)
        let own = RuleGroupSubscription(groupID: m.groups[0].id, url: URL(string: "https://evil.example/r")!, updatedAt: Date(timeIntervalSince1970: 0),
                                        items: m.rules.dropFirst().map { .init(id: $0.id, condition: $0.condition) }, listID: m.blocklists[0].id, contentCount: 2, entryCount: 3)
        same.values[StoreKey.ruleSubscriptions] = try text([own])
        #expect(lines(m, same) == nil)
        m.ruleSubscriptions = [own]
        #expect(lines(m, same) == [])
        let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(own))
        for (path, value) in changes(json) {
            guard let changed = try? JSONDecoder().decode(RuleGroupSubscription.self, from: JSONSerialization.data(withJSONObject: value)), changed != own else { continue }
            var other = same
            other.values[StoreKey.ruleSubscriptions] = try text([changed])
            #expect(lines(m, other) == nil, "\(path)")
        }
        same.values[StoreKey.ruleSubscriptions] = nil
        #expect(lines(m, same)?.contains { $0.contains("evil.example") } == true)
    }

    @Test func aHiddenChangeIsNotCoveredByAShownOne() throws {
        let m = try full(), same = try backup(of: m)
        var other = same
        other.rules[2].condition.server = .host("e.example")
        let shown = lines(m, other)
        other.rules[2].createdAt = Date()
        #expect(lines(m, other) != shown, "the newer of two equal rules decides")
        other = same
        other.settings.showAlerts = false
        let one = lines(m, other)
        other.settings.unusedRuleDays += 1
        #expect(lines(m, other) != one)
    }

    @Test func anotherOrderReadTopToBottomIsRefused() throws {
        let m = try full()
        m.setTopToBottom(true)
        let order = try #require(m.evaluationOrder)
        var other = try backup(of: m)
        #expect(lines(m, other) == [])
        other.values[StoreKey.evaluationOrder] = try text(Array(order.reversed()))
        #expect(order.count > 1 && lines(m, other) == nil)
    }

    @Test func anAddedAllowReadTopToBottomIsRefused() throws {
        let m = try full()
        m.setTopToBottom(true)
        var other = try backup(of: m)
        let rule = Rule(action: .allow, condition: RuleCondition(server: .host("new.example")), groupID: m.groups[1].id)
        other.rules.append(rule)
        other.values[StoreKey.evaluationOrder] = try text([rule.id] + (m.evaluationOrder ?? []))
        #expect(lines(m, other) == nil)
        m.setTopToBottom(false)
        other.values = try backup(of: m).values
        #expect(lines(m, other)?.contains { $0.contains("new.example") } == true)
    }

    @Test func aRuleDoesNotComeBackNewerThanItIsHere() throws {
        let m = try full()
        var other = try backup(of: m)
        other.rules[0].modifiedAt = .distantFuture
        other.rules[1].modifiedAt = Date(timeIntervalSince1970: 5)
        var new = other.rules[2]
        (new.id, new.modifiedAt) = (UUID(), .distantFuture)
        other.rules.append(new)
        let restored = m.controlRestorable(other).rules
        #expect(restored[0].modifiedAt == m.rules[0].modifiedAt && restored[1].modifiedAt == Date(timeIntervalSince1970: 5))
        #expect(restored[3].modifiedAt == nil)
    }

    @Test func aProfileWithAnUnknownGroupOrListIsRefused() throws {
        let m = try full(), same = try backup(of: m)
        var other = same
        other.profiles[0].enabledGroupIDs = [UUID()]
        #expect(lines(m, other) == nil)
        other = same
        other.profiles[0].enabledBlocklistIDs = [UUID()]
        #expect(lines(m, other) == nil)
    }

    @Test func aKeyOrValueThatCouldPassForALineIsRefused() throws {
        let m = try full()
        var other = try backup(of: m)
        other.groups[0].name = "a\u{202E}b\nAllow\u{201D}"
        #expect(lines(m, other) == nil)
        #expect(throws: ControlRestoreReview.CannotName.self) { try ControlRestoreReview.line("limits", ["x\nAllow": 1], [String: Any]()) }
        #expect(throws: ControlRestoreReview.CannotName.self) { try ControlRestoreReview.line("name", "a", "a\u{201D}, Allow") }
    }

    @Test func whatTheStoreWritesForThisSetupHasNoDifference() async throws {
        let store = try Store(location: .memory), m = AppModel(store: store, evaluator: RuleEngineEvaluator(), alertQueue: AlertQueue())
        m.bootstrapDefaults()
        m.isLoaded = true
        let rule = CustomAlertRule(title: "Odd port", severity: .critical, clauses: [CustomRuleClause(field: .remotePort, op: .equals, values: ["4444"])])
        var same = try backup(of: m)
        m.customRules = CustomAlertRuleSet([rule])
        same.values[StoreKey.customAlertRules] = try CustomAlertRuleJSON.exportRules([rule])
        m.detectionPolicies = ["portScan": DetectionPolicy(block: .forever, notify: true)]
        same.values[StoreKey.detectionPolicies] = try text(m.detectionPolicies)
        m.hostsProfiles = [HostsProfile(name: "Mine", content: "127.0.0.1 a.example")]
        same.values[StoreKey.hostsProfiles] = try text(m.hostsProfiles)
        #expect(lines(m, same) == [])
        let rules = try CustomAlertRuleJSON.exportRules([CustomAlertRule(title: "Later", clauses: rule.clauses), rule])
        let later = try rules.replacingCharacters(in: #require(rules.range(of: "\"equals\"")), with: "\"soundsLike\"")
        let plain = same.values[StoreKey.customAlertRules], set = m.customRules
        m.customRules = try CustomAlertRuleJSON.saved(later)
        #expect(lines(m, same) == nil)
        same.values[StoreKey.customAlertRules] = later
        #expect(lines(m, same) == [])
        m.customRules = set
        #expect(lines(m, same) == nil)
        same.values[StoreKey.customAlertRules] = plain
        #expect(lines(m, same) == [])
    }

    @Test func aReservedTextInABackupIsRefused() throws {
        let m = try full(), same = try backup(of: m)
        for note in [AppModel.holdNote, AppModel.watchNote, AppModel.reportNote, AppModel.temporaryNote, " \(AppModel.holdNote)\n"] {
            var other = same
            other.rules[2].notes = note
            #expect(lines(m, other) == nil, "\(note)")
            var new = same.rules[2]
            (new.id, new.notes) = (UUID(), note)
            other = same
            other.rules.append(new)
            #expect(lines(m, other) == nil, "added: \(note)")
            let has = try full()
            var own = has.rules[2]
            own.notes = note
            has.rules[2] = own
            other = try backup(of: has)
            #expect(lines(has, other) == [])
            other.rules[2].notes = "Mine"
            #expect(lines(has, other) == nil, "taken away: \(note)")
        }
        for name in ["Auto-block 203.0.113.9 (Port Scan)", "Connection rate limit: Example"] {
            var other = same
            other.rules[2].name = name
            #expect(lines(m, other) == nil, "\(name)")
        }
        for name in ["My Rules", "OpenSnitch Import", "Apple iCloud", "Contained: Claude", "Only in Home", "LuLu rules"] {
            var other = same
            other.groups[0].name = name
            #expect(lines(m, other) == nil, "\(name)")
        }
        var other = same
        other.rules[2].notes = "Any other text"
        #expect(lines(m, other) == [])
    }

    @Test func denyRulesOfAnotherProfileAreNamedWhenTheyGoOrChange() throws {
        let m = try full()
        let away = RuleGroup(name: "Away")
        m.groups.append(away)
        m.profiles[m.profiles.count - 1].enabledGroupIDs.insert(away.id)
        for index in 1...3 {
            m.rules.append(Rule(action: .deny, condition: RuleCondition(server: .host("away\(index).example")), createdAt: Date(timeIntervalSince1970: Double(index)), groupID: away.id))
        }
        let same = try backup(of: m)
        #expect(lines(m, same) == [])
        var other = same
        other.rules.removeAll { $0.groupID == away.id }
        let gone = try #require(lines(m, other)).joined(separator: "\n")
        #expect(gone.contains("stop blocking") && gone.contains("Deny rules: 3") && gone.contains("away1.example") && gone.contains("away3.example"), "\(gone)")
        other = same
        let index = try #require(other.rules.firstIndex { $0.condition.server == .host("away1.example") })
        other.rules[index].condition.server = .host("harmless.example")
        let changed = try #require(lines(m, other)).joined(separator: "\n")
        #expect(changed.contains("harmless.example") && changed.contains("away1.example"), "\(changed)")
    }
}

@MainActor @Suite("Reserved texts") struct ReservedTextTests {
    @Test func whatTheCodeWritesIsReserved() {
        for mark in RuleMark.allCases {
            let rule = Rule(notes: mark.note, action: .deny, condition: RuleCondition(), groupID: UUID())
            #expect(ReservedText.of(rule) == [mark.note] && rule.mark == mark)
        }
        let agent = AppRef(name: "Claude"), profile = "Home"
        for name in OwnGroupName.allCases.map(\.rawValue) + [AgentContainment.groupName(for: agent), ENGFUI.stored("Only in \(profile)"), AppleServices.iCloudGroupName,
                                                             AppModel.openSnitchGroupName, LuLuImport.groupName, RuleFileImport.unnamedGroup] {
            #expect(ReservedText.ofGroup(name) == name, "\(name)")
        }
        #expect(ReservedText.ofGroup("Work") == nil)
    }

    @Test func noOtherCodeReadsAMeaningFromANoteOrAName() throws {
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../Sources").standardizedFileURL
        let files = try #require(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil)).compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
        #expect(files.count > 100)
        let known = ["a.notes == b.notes", "rule.notes == pattern.detail", "rule.notes == LocalModelLimit.mark", "OwnGroupName.", "openSnitchGroupName", "iCloudGroupName", "NamePrefix",
                     "groupName(for: agent)", "$0.name == name && !$0.lifetime.isExpired", "rules.contains(where: { $0.name == name })",
                     "$0.name == result.group.name", "|| $0.name == group.name", "|| $0.name == theirGroups", "$0.name == target", "$0.name == request.target",
                     "rule.name.hasPrefix(prefix)",
                     "group.name == name && profiles", "|| $0.name == new.name"]
        let reads = try Regex(#"\.notes\s*(==|!=)|\.notes\.(hasPrefix|hasSuffix|contains)|[gG]roups\.(first|filter|contains)\b.*\.name\s*==|[rR]ules\.(first|filter|contains)\b.*\.name\s*==|(rule|group)\.name(\s*==|\.has(Pre|Suf)fix)"#)
        for file in files {
            for line in try String(contentsOf: file, encoding: .utf8).split(separator: "\n") where line.contains(reads) {
                #expect(known.contains { line.contains($0) }, "\(file.lastPathComponent): \(line)")
            }
        }
    }
}
