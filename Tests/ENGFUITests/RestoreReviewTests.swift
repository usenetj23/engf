import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Review of a restore") struct RestoreReviewTests {
    private struct Steps: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = (state ^ (state >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    @MainActor private struct Maker {
        var random = Steps(state: 22)
        let ids = (1...6).map { UUID(uuidString: "00000000-0000-0000-0000-00000000000\($0)")! }

        mutating func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
        mutating func some<T>(_ values: [T]) -> [T] { values.filter { _ in Bool.random(using: &random) } }
        mutating func often() -> Bool { pick([true, true, true, false]) }

        struct Setup {
            var profiles: [Profile], schedules: [Schedule], sections: [RuleSeparator], groups: [RuleGroup], lists: [Blocklist], rules: [Rule]
            var order: [UUID]?, alertRules: [CustomAlertRule], answers: [String: DetectionPolicy], hosts: [HostsProfile], active: UUID?
        }

        mutating func setup() -> Setup {
            let groups = some(Array(ids[0...2])).map { RuleGroup(id: $0, name: "G", isEnabled: often(), machineID: pick([nil, nil, "here", "there"])) }
            let schedules = some(Array(ids[0...1])).map { Schedule(id: $0, name: pick(["Night", "Noc\u{301}", "Noć"]), weekdays: Set(some([1, 2, 7])), windows: pick([[], [.init(start: 1, end: 5)]])) }
            let sections = some(Array(ids[3...5])).map { id in
                var section = RuleSeparator(name: "S", color: .blue)
                section.id = id; section.members = Set(some(Array(ids[0...3]))); section.groups = pick([nil, Set(some(Array(ids[0...2])))])
                section.isOff = pick([nil, false, true]); section.scheduleID = pick([nil, nil, ids[0]])
                return section
            }
            let sources: [BlocklistSource] = [.builtIn(version: 1), .builtIn(version: 2), .imported(path: "/a"), .remote(url: URL(string: "https://a.example/l")!)]
            let lists = some(Array(ids[0...3])).map { id in
                var list = Blocklist(id: pick([id, UUID()]), name: pick(["Ads", "Malware"]), source: pick(sources))
                (list.isEnabled, list.scope, list.machineID) = (often(), pick([.allApps, .allApps, .browsersOnly]), pick([nil, nil, nil, "here", "there"]))
                return list
            }
            let rules = some([0, 1, 2, 3, 4]).map { _ in
                Rule(action: pick([.allow, .deny, .ask]), condition: RuleCondition(app: .any), isEnabled: often(), groupID: pick(Array(ids[0...2])))
            }
            var profiles = some(Array(ids[0...3])).map { id in
                var profile = Profile(id: id, name: pick(["Home", "Work", "Default"]), mode: pick([.alert, .alert, .silentAllow, .silentDeny]), incomingDefault: pick([.allow, .deny]),
                                      wifiNetworks: some(["Dom", "Praca"]), activatesOnEthernet: pick([true, false, false]), isFallback: pick([true, false, false]), autoSwitch: often(),
                                      enabledGroupIDs: Set(some(Array(ids[0...2]))), enabledBlocklistIDs: Set(some(Array(ids[0...3]))), sortOrder: pick([0, 1, 2]),
                                      machineID: pick([nil, nil, nil, "here", "there"]))
                (profile.activatesOnHotspot, profile.activatesWithoutVPN, profile.activatesWithVPN) = (pick([nil, nil, false, true]), pick([nil, nil, nil, false, true]), pick([nil, nil, false, true]))
                (profile.scheduleID, profile.isSchedulePaused) = (pick([nil, nil, ids[0], ids[1]]), pick([nil, false, true]))
                (profile.activatesAtDailyBytes, profile.trustsLocalNetwork) = (pick([nil, nil, nil, 0, 5]), pick([nil, nil, false, true]))
                profile.dnsDomainResolvers = pick([nil, nil, [], ["a.example 1.1.1.1"], ["a.example 1.1.1.1", "b.example 1.1.1.1"]])
                return profile
            }
            if profiles.isEmpty { profiles = [Profile(id: ids[0], name: "Only")] }
            let alertRules = some(Array(ids[0...1])).map { id in
                CustomAlertRule(id: id, title: "T", isEnabled: often(), severity: pick([.info, .warning, .critical]), matchMode: pick([.all, .any]),
                                clauses: [CustomRuleClause(field: .domainOrSNI, op: pick([.contains, .equals]), values: [pick(["a", "ż", "z\u{307}"])])])
            }
            let answers = Dictionary(uniqueKeysWithValues: some(["malware", "beacon"]).map {
                ($0, DetectionPolicy(priority: pick([nil, .info, .warning, .critical]), block: pick([.none, .day, .forever]), notify: often(), webhook: often(), capture: often()))
            })
            let hosts = some([0, 1]).map { _ in HostsProfile(name: pick(["H", "I"]), content: pick(["a", "ż", "z\u{307}"]), isEnabled: often()) }
            return Setup(profiles: profiles, schedules: schedules, sections: sections, groups: groups, lists: lists, rules: rules, order: pick([nil, []]), alertRules: alertRules, answers: answers,
                         hosts: hosts, active: pick(profiles.map(\.id)))
        }

        mutating func changed(_ old: Setup) -> Setup {
            let new = setup()
            var result = old
            for part in some(Array(0..<11)) where pick([true, false, false]) {
                switch part {
                case 0: result.profiles = new.profiles
                case 1: result.schedules = new.schedules
                case 2: result.sections = new.sections
                case 3: result.groups = new.groups
                case 4: result.lists = new.lists
                case 5: result.rules = new.rules
                case 6: result.order = new.order
                case 7: result.alertRules = new.alertRules
                case 8: result.answers = new.answers
                case 9: result.hosts = new.hosts
                default: result.active = new.active
                }
            }
            for place in result.profiles.indices where pick([true, false, false]) {
                let other = pick(new.profiles)
                switch pick(Array(0..<8)) {
                case 0: result.profiles[place].mode = other.mode
                case 1: result.profiles[place].wifiNetworks = other.wifiNetworks
                case 2: result.profiles[place].scheduleID = other.scheduleID
                case 3: result.profiles[place].enabledBlocklistIDs = other.enabledBlocklistIDs
                case 4: result.profiles[place].enabledGroupIDs = other.enabledGroupIDs
                case 5: result.profiles[place].sortOrder = other.sortOrder
                case 6: result.profiles[place].trustsLocalNetwork = other.trustsLocalNetwork
                default: result.profiles[place].isFallback = other.isFallback
                }
            }
            return result
        }
    }

    @Test func theLibraryNamesWhatSwiftNamed() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        var maker = Maker(), sentences: Set<String> = []
        func saved(_ value: some Encodable) throws -> String { String(decoding: try JSONEncoder().encode(value), as: UTF8.self) }
        for round in 0..<3_000 {
            let mine = maker.setup()
            let theirs = maker.pick([true, true, false]) ? maker.changed(mine) : maker.setup()
            model.settings.ruleSyncID = "here"
            model.settings.switchProfilesAutomatically = maker.often()
            model.profiles = AppModel.withSingleFallback(mine.profiles)
            model.put(schedules: mine.schedules)
            (model.activeProfileID, model.ruleSeparators, model.groups, model.blocklists) = (mine.active, mine.sections, mine.groups, mine.lists)
            (model.rules, model.evaluationOrder, model.customRules, model.detectionPolicies, model.hostsProfiles) = (mine.rules, mine.order, CustomAlertRuleSet(mine.alertRules), mine.answers, mine.hosts)
            let network = NetworkSignature(subnet: try #require(CIDR("192.168.1.0/24")), gatewayMAC: "aa:bb:cc:dd:ee:ff").map { Set([$0]) } ?? []
            model.profileNetworks = Dictionary(uniqueKeysWithValues: maker.some(Array(maker.ids[0...3])).map { id in (id, maker.pick([[], network])) })

            var values = [StoreKey.schedules: try saved(theirs.schedules), StoreKey.ruleSeparators: try saved(theirs.sections), StoreKey.customAlertRules: try saved(theirs.alertRules),
                          StoreKey.detectionPolicies: try saved(theirs.answers), StoreKey.hostsProfiles: try saved(theirs.hosts)]
            values[StoreKey.evaluationOrder] = try theirs.order.map(saved)
            values[StoreKey.activeProfileID] = maker.often() ? theirs.active?.uuidString : nil
            var settings = model.settings
            settings.switchProfilesAutomatically = maker.often()
            let backup = SettingsBackup(groups: theirs.groups, rules: theirs.rules, appGroups: [], profiles: theirs.profiles, blocklists: theirs.lists, settings: settings, values: values)
            for everything in [true, false] {
                let found = model.whatRestoreWeakens(backup, takingEverything: everything)
                #expect(found == model.referenceWhatRestoreWeakens(backup, takingEverything: everything), "round \(round)")
                sentences.formUnion(found.map { $0.filter { !$0.isNumber } })
            }
        }
        #expect(sentences.count > 60, "\(sentences.count)")
    }
}
