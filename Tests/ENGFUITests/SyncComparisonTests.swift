import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@Suite("What another Mac offers") struct SyncComparisonTests {
    private struct Steps: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = (state ^ (state >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    private struct Maker {
        var random: Steps
        let ids = (1...6).map { UUID(uuidString: "00000000-0000-0000-0000-00000000000\($0)")! }
        let start = Date(timeIntervalSince1970: 2_000_000_000)
        let builtIn = BuiltInRules.factory(createdAt: .distantPast)[0].id

        mutating func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
        mutating func some<T>(_ values: [T]) -> [T] { values.filter { _ in Bool.random(using: &random) } }
        mutating func rarely<T>(_ value: T, else other: T) -> T { pick([value, other, other, other, other, other, other]) }

        mutating func entries() -> [String] { some(["a.example", "*.b.example", "10.0.0.0/8", "10.0.0.5", "fe80::/10", "192.168.0.1-192.168.0.9", "z\u{307}.example", "ż.example", "1.2.3"]) }

        mutating func rule(_ id: UUID) -> Rule {
            let path = pick(["/Applications/A.app", "/Users/a/Library/Developer/CoreSimulator/A.app", nil])
            let ref = AppRef(name: pick(["A", "B"]), bundleID: "b", teamID: pick(["t", "t", nil]), path: path, identifyBy: rarely(.path, else: .signature))
            let server: ServerMatcher = pick([.group(id), .group(id), .group(id), .group(ids[0]), .any, .host("a.example"), .domain("b.example"), .cidr(CIDR("10.0.0.0/8")!), .cidr(CIDR("10.0.0.5")!),
                                              .regex("a"), .network(.localNetwork), .host("1.2.3")])
            var rule = Rule(id: id, name: rarely("ż", else: ""), notes: rarely("n", else: ""), action: pick([.allow, .allow, .deny, .deny, .ask, .pass]),
                            condition: RuleCondition(app: rarely(.any, else: .app(ref)), server: server, port: rarely(.single(80), else: .any)),
                            isEnabled: rarely(false, else: true), createdAt: start + pick([0, 10]), modifiedAt: pick([nil, nil, start + 5, start + 20]), matchCount: pick([0, 3]),
                            lifetime: rarely(pick([.until(start + 90), .until(start + 200)]), else: .forever), groupID: pick([ids[0], ids[1]]), sortOrder: pick([0, 1]),
                            isPriority: rarely(true, else: false), isUnapproved: rarely(true, else: false), machineID: rarely("there", else: nil))
            (rule.vpn, rule.coversHelpers, rule.isAutomaticBlock) = (rarely(.required, else: nil), rarely(true, else: nil), rarely(true, else: nil))
            (rule.routeVia, rule.blocksUnlessAllowed) = (rarely(.interface(name: "en0"), else: nil), rarely(true, else: nil))
            return rule
        }

        mutating func lists() -> [HostGroup] {
            some(ids).map { HostGroup(id: $0, name: "Servers", entries: entries(), machineID: rarely("there", else: nil)) }
        }

        mutating func complete(_ lists: [HostGroup], for rules: [Rule]) -> [HostGroup] {
            let missing = rules.filter { rule in rule.condition.server == .group(rule.id) && !lists.contains { $0.id == rule.id } }
            return lists + missing.compactMap { rarely(nil, else: HostGroup(id: $0.id, name: "Servers", entries: entries())) }
        }

        mutating func groups() -> [RuleGroup] { some(ids).map { RuleGroup(id: $0, name: pick(["G", "H", "ż", "z\u{307}"])) } }

        mutating func profile(_ id: UUID) -> Profile {
            var profile = Profile(id: id, name: pick(["P", "P", "R"]), mode: pick([.alert, .alert, .silentDeny, .silentAllow]), incomingDefault: pick([.allow, .deny]),
                                  wifiNetworks: rarely(["w"], else: []), isFallback: pick([true, false]), enabledGroupIDs: Set(some(ids)), enabledBlocklistIDs: Set(some(ids)), sortOrder: pick([0, 1]), machineID: rarely("there", else: nil))
            profile.trustsLocalNetwork = pick([nil, false, false, true])
            (profile.dnsDomainResolvers, profile.activatesAtDailyBytes) = (rarely(["a=https://d.example/q"], else: nil), rarely(5, else: nil))
            return profile
        }

        mutating func here() -> SyncComparison.Here {
            var here = SyncComparison.Here(rules: (some(ids) + some([builtIn])).map { rule($0) })
            here.passing = some([UUID(uuidString: "00000000-0000-0000-0000-000000000007")!]).map { var rule = rule($0); rule.lifetime = .untilQuit; return rule }
            (here.groups, here.hostGroups, here.listIDs) = (groups(), complete(lists(), for: here.rules), some(ids))
            here.appGroups = some(ids).map { AppGroup(id: $0, name: pick(["A", "B"]), members: []) }
            here.portGroups = some(ids).map { PortGroup(id: $0, name: "P", entries: pick([["80"], ["443"]])) }
            here.profiles = some(ids).map { profile($0) }
            here.subscriptions = some([0, 1]).map { .init(groupID: ids[$0], listID: rarely(nil, else: ids[$0 + 2])) }
            here.deleted = some(ids).map { .init(id: $0, at: start + pick([1, 15, 30]), isMerged: pick([nil, true])) }
            return here
        }

        mutating func archive(like here: SyncComparison.Here) -> RulesArchive {
            let other = self.here()
            func mix<T: Identifiable>(_ theirs: [T], _ mine: [T], _ same: Set<Int>) -> [T] { theirs.enumerated().map { place, item in same.contains(place) ? mine.first { $0.id == item.id } ?? item : item } }
            var rules = mix(other.rules, here.rules, Set(some(Array(0..<4))))
            for place in rules.indices where Bool.random(using: &random) { rules[place].modifiedAt = start + 30; if Bool.random(using: &random) { rules[place].vpn = .exempt } }
            var archive = RulesArchive(groups: other.groups, rules: rules, appGroups: mix(other.appGroups, here.appGroups, [0, 2]),
                                       hostGroups: rarely(nil, else: complete(mix(other.hostGroups, here.hostGroups, [1]), for: rules)), portGroups: mix(other.portGroups, here.portGroups, [0]))
            archive.profiles = mix(other.profiles, here.profiles, Set(some([0, 1, 2])))
            archive.deletedRules = (some(ids) + some([builtIn])).map { .init(id: $0, at: start + pick([1, 15, 30])) }
            return archive
        }
    }

    @Test(arguments: 0..<8) func theLibraryOffersWhatSwiftOffered(part: UInt64) throws {
        var maker = Maker(random: Steps(state: 91 &+ part &* 7_919))
        var seen = Array(repeating: 0, count: 9)
        for round in 0..<750 {
            let here = maker.here(), archive = maker.archive(like: here), now = maker.start + 100
            let expected = ReferenceRuleSync(here: here, archive: archive, installation: "here", now: now).offer()
            let found = SyncComparison(here, theirs: archive, withProfiles: true, installation: "here", now: now).offer()
            #expect(found == expected, "part \(part), round \(round)")
            let counts = [expected.added.count, expected.changed.count, expected.deletions.count, expected.appGroups.count, expected.hostGroups.count, expected.portGroups.count,
                          expected.blocked.count, expected.allowed.count, expected.profiles.filter { !$0.isNew }.count]
            for (place, count) in counts.enumerated() where count > 0 { seen[place] += 1 }
        }
        #expect(seen.allSatisfy { $0 > 10 }, "\(seen)")
    }

    @Test func aChangedKillSwitchIsOffered() {
        let start = Date(timeIntervalSince1970: 2_000_000_000), group = UUID()
        let mine = Rule(action: .allow, condition: RuleCondition(server: .host("a.example")), createdAt: start, groupID: group)
        for change: (inout Rule) -> Void in [{ $0.vpn = .required }, { $0.routeVia = .interface(name: "en0") }, { $0.coversHelpers = true }, { $0.blocksUnlessAllowed = true }] {
            var theirs = mine
            change(&theirs)
            theirs.modifiedAt = start + 5
            let offer = SyncComparison(.init(rules: [mine]), theirs: RulesArchive(groups: [], rules: [theirs]), withProfiles: false, installation: "", now: start + 9).offer()
            #expect(offer?.changed == [0])
        }
    }

    @Test func manyRulesTakeAMoment() throws {
        let start = Date(timeIntervalSince1970: 2_000_000_000), group = UUID()
        let rules = (0..<3_000).map { Rule(action: .deny, condition: RuleCondition(server: .host("h\($0).example")), createdAt: start, groupID: group) }
        let comparison = SyncComparison(.init(rules: rules), theirs: RulesArchive(groups: [], rules: rules.map { var rule = $0; rule.id = UUID(); return rule }), withProfiles: false, installation: "", now: start)
        var offer: SyncComparison.Offer?
        let time = ContinuousClock().measure { offer = comparison.offer() }
        #expect(offer?.added == [])
        #expect(time < .seconds(5))
    }

    @Test func aProfileThatLoosensNeedsALook() throws {
        var trusting = Profile(name: "C"), resolving = Profile(name: "D")
        (trusting.trustsLocalNetwork, resolving.dnsDomainResolvers) = (true, ["bank.example=https://dns.attacker.example/q"])
        var archive = RulesArchive(groups: [], rules: [])
        archive.profiles = [Profile(name: "A", mode: .silentDeny), Profile(name: "B", mode: .silentAllow), trusting, resolving]
        let offer = try #require(SyncComparison(.init(rules: []), theirs: archive, withProfiles: true, installation: "", now: Date()).offer())
        #expect(offer.profiles.map(\.isNew) == [true, true, true, true] && offer.profiles.map(\.needsLook) == [false, true, true, true])
        #expect(SyncComparison(.init(rules: []), theirs: archive, withProfiles: false, installation: "", now: Date()).offer()?.profiles == [])
    }
}
