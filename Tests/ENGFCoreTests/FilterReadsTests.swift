import ENGFRust
import Foundation
import Testing
@testable import ENGFCore

@Suite struct FilterReadsTests {

    private static let ports = ["443", "8000-8100", "tcp:https", "dhcp/udp", " 53 ", "9-1", "", "tcp", "0", "+80", "65536", "TCP:22", "80 443", "http-alt", "1-65535/udp", "x"]
        + PortServices.catalog.map(\.name)
    private static let servers = ["10.0.0.0/8", "a.b..", "*.a.b..", "192.0.2.10-20", "192.0.2.1 - 192.0.3.9", "2001:db8::1-2001:db8::ff", "*.a.example", " B.Example. ", "1.2.3", "a b", "", "192.0.2.9-1",
                                  "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "0.0.0.0-255.255.255.255", "192.0.2.1-+7", "x-y.example", "*.", "10.0.0.300", "żółw.example", "*.10.1", "\n1.1.1.1\t"]
    private static let patterns = ["16 03 ?? 01", "1603", "16 0a", "??", "", "1", "zz", String(repeating: "AA ", count: 63) + "AA", String(repeating: "AA", count: 65), "AA\u{a0}BB"]
    private static let expressions = ["^a\\.", "(", "e\u{301}", "\u{e9}", "żółw", "[a-z]+$", "b"]
    private static let paths = ["/Library/Developer/CoreSimulator/Volumes/x", "/Users/u/Library/Developer/CoreSimulator/Devices/x", "/Users/u/Library/Developer/CoreSimulator", "/opt/node/*/bin/node", "/opt/node/*", "/a*b/c"]
    private static let routes: [RouteTarget] = [.interface(name: "en0"), .interface(name: "utun3"), .interface(name: ""), .endpoint(host: "10.1", port: nil), .endpoint(host: "0x0a000002", port: 80),
                                                .endpoint(host: "a.example", port: 443), .vpn(serviceID: nil), .vpn(serviceID: "S-1"), .socks5(host: "127.0.0.1", port: 9)]

    static func setup(_ r: RandomSetup) throws -> FilterConfiguration {
        var c = try r.value(FilterConfiguration.self)
        func isRare(_ one: Int = 6) -> Bool { r.number(below: one) == 0 }
        func some<T>(_ items: [T]) -> [T] { (0..<r.number(below: 5)).map { _ in r.oneOf(items) } }
        func id(_ ids: [UUID]) -> UUID { ids.isEmpty || isRare(12) ? UUID() : r.oneOf(ids) }
        while c.rules.count < 6 { c.rules.append(try r.value(Rule.self)) }
        for i in c.rules.indices { c.rules[i].hasUnknownCondition = nil }
        for i in c.hostGroups.indices {
            c.hostGroups[i].entries += some(servers); c.hostGroups[i].ports += isRare(2) ? [] : some(ports.filter { isRare(9) || PortGroup.isValid($0) })
            c.hostGroups[i].patterns = try some(patterns).map { try JSONDecoder().decode(BytePattern.self, from: JSONEncoder().encode(["hex": $0, "direction": "inbound"])) }
        }
        for i in c.portGroups.indices { c.portGroups[i].entries += some(ports) }
        if isRare(), let first = c.hostGroups.first { c.hostGroups.append(first); c.hostGroups[c.hostGroups.count - 1].entries = ["one.example"] }
        if isRare(), let first = c.schedules.first { c.schedules.append(first) }
        for i in c.appGroups.indices { c.appGroups[i].tags = AppGroup.normalizedTags(some(["e\u{301}t\u{e9}", "\u{e9}te\u{301}", "work", "żółw"])); c.appGroups[i].scheduleID = isRare(2) ? nil : id(c.schedules.map(\.id)) }
        c.localRanges = some(["203.0.113.0/24", " 198.51.100.1 ", "0.0.0.0/7", "2001:db8::/15", "2001:db8::/16", "x"])
        for i in c.rules.indices {
            var rule = c.rules[i]
            rule.groupID = isRare(30) ? ManagedSettings.groupID : id(c.groups.map(\.id))
            if isRare(3) { rule.condition.app = r.oneOf([.group(id(c.appGroups.map(\.id))), .tag("e\u{301}te\u{301}"), .tag("work"), .any]) }
            if isRare(3) { rule.condition.server = r.oneOf([.group(id(c.hostGroups.map(\.id))), .regex(r.oneOf(expressions)), .host("a.example"), .any]) }
            if isRare(3) { rule.condition.port = .group(id(c.portGroups.map(\.id))) }
            if isRare(4), case .app(var ref) = rule.condition.app { ref.path = r.oneOf(paths); rule.condition.app = .app(ref) }
            rule.scheduleID = isRare(2) ? nil : id(c.schedules.map(\.id)); rule.sectionScheduleID = isRare(2) ? nil : id(c.schedules.map(\.id))
            if isRare(2) { rule.routeVia = r.oneOf(routes) }
            if isRare(2) { rule.action = .allow }
            if isRare(3) { rule.routeFallback = RouteFallback(interface: r.oneOf(["en1", "en0", "e n", "en14"]), maxLatencyMilliseconds: r.oneOf([nil, 9, 10, 5000, 5001]), maxLossPercent: r.oneOf([nil, 1, 99, 100])) }
            if isRare(3) { c.linkFallbacks.insert(rule.id) }
            c.rules[i] = rule
        }
        if isRare(9) { c.groups.append(ManagedSettings.group) }
        for list in c.blocklists where isRare(2) { c.listSchedules[list.id] = id(c.schedules.map(\.id)); if isRare(2) { c.listGroupSchedules = [list.id: id(c.schedules.map(\.id))] } }
        if isRare(2) { c.listSchedules = c.listSchedules.filter { pair in c.blocklists.contains { $0.id == pair.key } } }
        return c
    }

    private static let managedRules = [
        ManagedSettings.ManagedRule(action: .deny, app: "com.example.é", team: "ABCDE12345", server: .domain("a.example"), port: .range(1, 9), transport: .tcp, direction: .both, name: "One"),
        ManagedSettings.ManagedRule(action: .allow, app: "/usr/bin/x", team: nil, server: .cidr(CIDR("10.0.0.0/8")!), port: .any, transport: .any, direction: .outgoing, name: nil)
    ]

    private static func now(_ r: RandomSetup) -> FilterForm.Now {
        var now = FilterForm.Now()
        now.isOutsideVPN = r.number(below: 3) == 0
        now.isUnknownNetwork = r.number(below: 3) == 0
        now.isStrict = r.number(below: 8) == 0
        now.kinds = [nil, [], [.wifi, .vpn], [.other]][r.number(below: 4)]
        let modes: [OperatingMode?] = [nil, .silentDeny, .silentAllow, .alert]
        if r.number(below: 3) == 0 { now.managed = ManagedSettings(mode: modes[r.number(below: 4)], rules: r.number(below: 2) == 0 ? managedRules : []) }
        return now
    }

    private static func filled(_ c: FilterConfiguration, boot: Date = Date(timeIntervalSinceReferenceDate: 0)) throws -> FilterForm {
        let form = try FilterForm(#require(FilterIPC.encode(c)), isSaved: true, boot: boot)
        #expect(FilterForm.Contents().fill(form) == .whole)
        return form
    }


    private static func difference(_ rust: [UInt8], _ swift: [UInt8]) -> String? {
        guard rust != swift else { return nil }
        let place = zip(rust, swift).prefix { $0 == $1 }.count
        return "at \(place): \(rust.dropFirst(max(0, place - 24)).prefix(48).map(Int.init)) for \(swift.dropFirst(max(0, place - 24)).prefix(48).map(Int.init))"
    }

    @Test func theRulesAreThoseSwiftSends() throws {
        for seed in 0..<1_500 {
            let r = RandomSetup(seed: UInt64(seed))
            var c = try Self.setup(r)
            let now = Self.now(r), boot = (c.pause?.bootTime ?? Date()) + [0, 29, -29, 31][r.number(below: 4)]
            if seed % 5 == 0, let rule = now.managed?.engineRules.first { c.rules[0].id = rule.id }
            if seed % 7 == 0, !c.rules.isEmpty { c.rules[seed % c.rules.count].notes = LocalModelLimit.mark }
            let form = try Self.filled(c, boot: boot)
            if c.pause?.isSameBoot(boot) == false { c.pause = nil }
            let inForce = now.inForce(c), swift = FilterForm.swiftBlocks(inForce, isStrict: now.isStrict)
            #expect(Self.difference(form.block(.rules, now), swift.rules) == nil, "seed \(seed)")
            #expect(Self.difference(form.block(.routes, now), swift.routes) == nil, "seed \(seed)")
            let used = inForce.rules.compactMap { if case .regex(let pattern) = $0.condition.server { pattern } else { nil } }
            #expect(form.expressions(now) == Set(used).sorted(), "seed \(seed)")
            let bytes = now.bytes, rules = engf_filter_rules(form.update, bytes, bytes.count)
            #expect((rules != nil) == (RuleCore(inForce, countryLookup: nil, isStrict: now.isStrict) != nil), "seed \(seed)")
            engf_rules_free(rules)
        }
    }

    @Test func theRulesOfTheEngineTestsToo() throws {
        for seed in 0..<300 {
            var r = RuleCoreFixture.Seeded(state: UInt64(seed))
            let c = RuleCoreFixture.configuration(&r, rules: 40), form = try Self.filled(c, boot: c.pause?.bootTime ?? Date())
            var now = FilterForm.Now()
            now.kinds = c.activeInterfaceKinds
            let swift = FilterForm.swiftBlocks(now.inForce(c), isStrict: false)
            #expect(Self.difference(form.block(.rules, now), swift.rules) == nil && Self.difference(form.block(.routes, now), swift.routes) == nil, "seed \(seed)")
        }
    }

    @Test func aBrokenQuestionGivesNoRules() throws {
        let form = try Self.filled(FilterConfiguration()), now = FilterForm.Now().bytes
        #expect(engf_filter_rules(form.update, now, now.count - 1) == nil && engf_filter_rules(form.update, now + [0], now.count + 1) == nil && engf_filter_rules(nil, now, now.count) == nil)
    }

    @Test func theMembersAreThoseSwiftReads() throws {
        var seen: Set<String> = []
        for seed in 0..<300 {
            var c = try Self.setup(RandomSetup(seed: UInt64(seed)))
            c.exitCountries = seed % 2 == 0 ? ["utun3": "DE", "en0": "é"] : [:]
            let form = try Self.filled(c, boot: c.pause?.bootTime ?? Date())
            let sent = try #require(FilterIPC.encode(c))
            c = try #require(FilterIPC.decode(FilterConfiguration.self, from: sent))
            for i in c.blocklists.indices { c.blocklists[i].entries = [] }
            guard case .object(let written)? = Tree(try SavedForm.Dates.since2001.encoder.encode(c)) else { Issue.record("no object"); return }
            let members = Dictionary(uniqueKeysWithValues: written.map { ($0.name, Tree.object([$0]).inOrder.text) })
            seen.formUnion(members.keys)
            for name in seen.union(["later"]) {
                let member = try form.member(name).map { try SavedFormTests.inOrder(Data("{\"\(name)\":".utf8) + $0 + Data("}".utf8)) }
                #expect(member == members[name], "seed \(seed) \(name)")
            }
        }
        #expect(seen.isSuperset(of: ["pause", "profile", "noVPNProfile", "unknownNetworkProfile", "profileNetwork", "revertWindow", "inspection", "exitCountries", "exitReadAt", "alertTimeout", "dataLimitUntil"]), "\(seen.sorted())")
    }


    private static func sentence(_ p: FilterForm.Problem, _ u: ConfigurationUpdate) -> String {
        let c = u.configuration, (one, other) = (String(p.numbers.0), String(p.numbers.1))
        var rule: String { c.rules[p.place].storedDisplayName(appGroups: c.appGroups) }
        var object: HostGroup { c.hostGroups[p.place] }
        var group: String { c.appGroups[p.place].name }
        func fault() -> String {
            guard let f = p.fault else { return "" }
            return switch f.kind {
            case 0: stored("The pattern is longer than \(BytePattern.maximumBytes) bytes")
            case 1: stored("The pattern is empty")
            case 2: stored("The pattern needs two characters per byte")
            case 3: stored("“\(f.text)” is not a hex byte or ??")
            case 4: stored("The pattern needs at least one byte that is not ??")
            case 5: stored("The offset must be between 0 and \(String(f.one)) for a pattern of \(Int(f.other)) bytes")
            case 6: stored("The end of the offset range must be between \(String(f.one)) and \(String(f.other))")
            default: stored("The pattern is not in its canonical form")
            }
        }
        func route() -> String { if case .interface(let name)? = c.rules[p.place].routeVia { name } else { "" } }
        func blocks() -> Bool { [c.rules[p.place].action, c.rules[p.place].scheduledAction].contains(.deny) }
        let kinds: [HostGroup.Kind: String] = [.group: "host group", .host: "host", .network: "network", .range: "range"]
        let sentences: [() -> String] = [
            { "\(one) rules (at most \(other))" }, { "\(one) rule groups (at most \(other))" }, { "\(one) application groups (at most \(other))" },
            { "\(one) host groups (at most \(other))" }, { "\(one) port groups (at most \(other))" }, { "\(one) schedules (at most \(other))" }, { "\(one) blocklists (at most \(other))" },
            { "\(one) entries in host group \(object.name) (at most \(other))" }, { "\(one) members in application group \(group) (at most \(other))" },
            { "\(one) byte patterns (at most \(other))" }, { "\(one) byte patterns in \(object.name) (at most \(other))" },
            { "rule \(rule) is in a group that does not exist" }, { "rule \(rule) names an application group that does not exist" }, { "rule \(rule) names a host group that does not exist" },
            { "rule \(rule) has a regular expression that cannot be used" }, { "rule \(rule) names a port group that does not exist" }, { "rule \(rule) uses a schedule that does not exist" },
            { "rule \(rule) cannot use its route via \(route()): what it matches may only leave through a VPN" }, { "rule \(rule) \(blocks() ? "only blocks" : "does nothing"): its separator uses a schedule that does not exist" },
            { "own application \(object.name) has more than 1000 ports" }, { "own application \(object.name) has a port that cannot be read" },
            { "\(kinds[object.kind] ?? "") \(object.name) carries byte patterns, only an own application may" }, { "own application \(object.name) has a byte pattern that cannot be used: \(fault())" },
            { "application group \(group) has more than 32 tags" }, { "application group \(group) uses a schedule that does not exist" },
            { "a list schedule refers to a list or schedule that does not exist" }, { "the update carries a revert plan, which only the filter makes" },
            { "a blocklist arrived with \(one) entries, not the \(other) it announced" }, { "a blocklist of \(one) entries (at most \(other))" }, { "\(one) blocklist entries in one update (at most \(other))" },
            { "\(one) networks in the ranges of host groups (at most \(other))" }]
        return sentences[Int(p.kind)]()
    }

    static func compare(_ u: ConfigurationUpdate, _ note: String, _ kinds: inout Set<UInt8>) throws {
        let form = try FilterForm(#require(FilterIPC.encode(u)), isSaved: false), found = try form.problems()
        kinds.formUnion(found.map(\.kind))
        let plain = { (text: String) in Localization.inEnglish { shown(text) } }
        let (swift, rust) = (ConfigurationValidator.check(u.configuration), found.filter { $0.kind < 26 })
        #expect(rust.map { sentence($0, u) } == swift.map { plain($0.text) }, "\(note)")
        #expect(rust.map(\.holdsBack) == swift.map(\.holdsBack), "\(note)")
        #expect(rust.map { (11...18).contains($0.kind) ? u.configuration.rules[$0.place].id : nil } == swift.map(\.ruleID), "\(note)")
        #expect(found.filter(\.holdsBack).map { sentence($0, u) } == ConfigurationValidator.problems(in: u).map(plain), "\(note)")
    }

    @Test func theSameIsWrongWithIt() throws {
        var kinds: Set<UInt8> = []
        for seed in 0..<1_500 {
            let r = RandomSetup(seed: UInt64(seed))
            var c = try Self.setup(r)
            if seed % 4 != 0 { for i in c.hostGroups.indices { c.hostGroups[i].patterns = seed % 4 == 1 ? Array(c.hostGroups[i].patterns.prefix(1)) : [] } }
            c.routingEnabled = true
            for i in c.rules.indices where r.number(below: 2) == 0 { c.rules[i].isEnabled = true; c.rules[i].vpn = r.oneOf([nil, nil, .required]) }
            let contents = (0..<r.number(below: 3)).map { _ in ConfigurationUpdate.Content(version: BlocklistVersion(id: UUID(), updatedAt: Date(), count: r.number(below: 3)), entries: [BlocklistEntry("a.example")!]) }
            try Self.compare(ConfigurationUpdate(configuration: c, contents: contents), "seed \(seed)", &kinds)
        }
        let expected = Set((9...27).map(UInt8.init)).subtracting([9, 10, 19, 23])
        #expect(expected.subtracting(kinds).isEmpty, "not seen: \(expected.subtracting(kinds).sorted())")
    }

    @Test func theLimitsAreTheSame() throws {
        var kinds: Set<UInt8> = []
        let group = RuleGroup(name: "G"), pattern = try BytePattern.parse(hex: "AA", direction: .inbound), ref = AppRef(name: "a")
        func check(_ note: String, _ change: (inout FilterConfiguration, Int) -> Void, _ limit: Int) throws {
            for over in [0, 1] {
                var c = FilterConfiguration(groups: [group])
                change(&c, limit + over)
                try Self.compare(ConfigurationUpdate(configuration: c, contents: []), "\(note) \(over)", &kinds)
            }
        }
        let rule = Rule(action: .deny, condition: RuleCondition(), groupID: group.id)
        try check("rules", { $0.rules = Array(repeating: rule, count: $1) }, FilterLimits.rules)
        try check("groups", { $0.groups = Array(repeating: group, count: $1) }, FilterLimits.groups)
        try check("app groups", { $0.appGroups = Array(repeating: AppGroup(name: "A"), count: $1) }, FilterLimits.appGroups)
        try check("host groups", { $0.hostGroups = Array(repeating: HostGroup(name: "H"), count: $1) }, FilterLimits.hostGroups)
        try check("port groups", { $0.portGroups = Array(repeating: PortGroup(name: "P"), count: $1) }, FilterLimits.portGroups)
        try check("schedules", { $0.schedules = Array(repeating: Schedule(name: "S"), count: $1) }, FilterLimits.schedules)
        try check("lists", { $0.blocklists = Array(repeating: Blocklist(name: "L", source: .builtIn(version: 1)), count: $1) }, FilterLimits.blocklists)
        try check("entries", { $0.hostGroups = [HostGroup(name: "H", entries: Array(repeating: "a.example", count: $1))] }, FilterLimits.entriesPerGroup)
        try check("members", { $0.appGroups = [AppGroup(name: "A", members: Array(repeating: ref, count: $1))] }, FilterLimits.membersPerAppGroup)
        try check("patterns", { c, count in c.hostGroups = (0..<count).map { HostGroup(name: "H\($0)", kind: .application, patterns: [pattern]) } }, FilterLimits.bytePatterns)
        try check("patterns of one", { $0.hostGroups = [HostGroup(name: "H", kind: .application, patterns: Array(repeating: pattern, count: $1))] }, BytePattern.maximumPerObject)
        try check("ports", { $0.hostGroups = [HostGroup(name: "H", kind: .application, ports: Array(repeating: "443", count: $1))] }, PortGroup.maxEntries)
        #expect(kinds == Set((0...10).map(UInt8.init) + [19]))
    }

    @Test func aRouteOutsideTheVPN() throws {
        var kinds: Set<UInt8> = [], found = 0
        let group = RuleGroup(name: "G"), app = AppRef(name: "A", path: "/a")
        let servers: [ServerMatcher] = [.any, .host("a.example"), .host("192.0.2.1"), .host("::1"), .domain("a.example"), .regex("a"), .cidr(CIDR("10.0.0.0/8")!), .network(.localNetwork)]
        for server in servers {
            for vpn in [nil, .required, .exempt] as [VPNPolicy?] {
                for route in [.interface(name: "en0"), .interface(name: "utun3"), .vpn(serviceID: nil)] as [RouteTarget] {
                    for other in [nil, .any, .app(app), .app(AppRef(name: "B", path: "/b"))] as [AppMatcher?] {
                        var rule = Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
                        rule.condition.server = server; rule.condition.app = .app(app); rule.vpn = vpn; rule.routeVia = route
                        var exempt = Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
                        exempt.condition.app = other ?? .any; exempt.vpn = .exempt
                        var c = FilterConfiguration(rules: other == nil ? [rule] : [rule, exempt], groups: [group])
                        c.routingEnabled = true; c.vpnKillSwitch = true
                        found += ConfigurationValidator.check(c).count
                        try Self.compare(ConfigurationUpdate(configuration: c, contents: []), "\(server) \(String(describing: vpn)) \(route)", &kinds)
                    }
                }
            }
        }
        #expect(kinds == [17] && found > 20)
    }

    @Test func offsetsOfPatterns() throws {
        var kinds: Set<UInt8> = []
        for (offset, end) in [(0, nil), (-1, nil), (2047, nil), (2048, nil), (3, 3), (3, 2), (3, 2047), (3, 2048)] as [(Int, Int?)] {
            let pattern = Data(#"{"hex":"AA","offset":\#(offset),"direction":"inbound"\#(end.map { ",\"offsetEnd\":\($0)" } ?? "")}"#.utf8)
            let group = HostGroup(name: "H", kind: .application, patterns: [try JSONDecoder().decode(BytePattern.self, from: pattern)])
            try Self.compare(ConfigurationUpdate(configuration: FilterConfiguration(hostGroups: [group]), contents: []), "\(offset) \(end ?? -9)", &kinds)
        }
        #expect(kinds == [22])
    }


    private static func update(contents: String, configuration more: String = "") -> Data {
        Data(#"{"configuration":{"rules":[],"groups":[],"blocklists":[],"appGroups":[],"mode":"alert","filterEnabled":true\#(more)},"contents":\#(contents)}"#.utf8)
    }

    @Test func whatSwiftCannotReadIsRefused() throws {
        let version = #""version":{"id":"11111111-1111-4111-8111-111111111111","updatedAt":1,"count":1}"#
        let texts = ["[]", "[{\(version),\"entries\":[\"a.example\"]}]", "[{\(version),\"entries\":[ ]}]", "[{\(version),\"entries\":[\"a.example\",]}]", "[{\(version),\"entries\":[\"a.example\",\"no entry\"]}]",
                     "[{\(version),\"entries\":[1]}]", "[{\(version),\"entries\":[null]}]", "[{\(version),\"entries\":null}]", "[{\(version)}]", "[{\"entries\":[]}]", "[{\(version),\"entries\":[\"a.example\"],\"entries\":[1]}]",
                     "[{\(version),\"entries\":[1],\"entries\":[\"a.example\"]}]", "[{\(version),\"entries\":[[\"a.example\"]]}]", "[{\(version),\"entries\":[\"a.example\" \"b.example\"]}]", "[{\(version),\"entries\":[\"\\ud800\"]}]",
                     "[{\(version),\"entries\":\"@0\"}]", "[{\(version),\"entries\":@0}]", "[[{\(version),\"entries\":[]}]]", "{}", "null", "[{\(version),\"later\":{\"entries\":[1]},\"entries\":[]}]"]
        var read = 0
        for text in texts {
            let data = Self.update(contents: text), swift = FilterIPC.decode(ConfigurationUpdate.self, from: data)
            #expect(((try? FilterForm(data, isSaved: false)) != nil) == (swift != nil), "\(text)")
            if swift != nil { read += 1 }
        }
        #expect(read > 4 && read < texts.count - 4)
        #expect(throws: FilterForm.Refusal.unread) { try FilterForm(Data(), isSaved: true) }
        #expect(throws: FilterForm.Refusal.tooLarge) { try FilterForm(Data(count: FilterLimits.updateBytes + 1), isSaved: false) }
    }

    @Test func inspectionIsCutToItsBounds() throws {
        func inspection(rules: [String], sids: [Int], apps: Int) throws -> Data {
            let app = String(decoding: try JSONEncoder().encode(AppRef(name: "a")), as: UTF8.self)
            let lines = String(decoding: try JSONEncoder().encode(rules), as: UTF8.self)
            return Self.update(contents: "[]", configuration: #","inspection":{"rules":\#(lines.dropLast() + (rules.isEmpty ? "" : ",") + "7,null]"),"dropSIDs":["x",\#(sids.map(String.init).joined(separator: ","))],"exemptApps":[\#(Array(repeating: app, count: apps).joined(separator: ","))]}"#)
        }
        let line = String(repeating: "x", count: 4_096)
        let cases: [([String], [Int], Int)] = [
            ([], [1], 0), ((0..<2_001).map { "r\($0)" }, Array((0..<2_005).reversed()), 501), (Array(repeating: line, count: 129), [1, 1, 2], 1), ([line + "x", "a\nb", "a\u{2028}b", "a\u{b}", "ok", "\r"], [3], 2),
            (Array(repeating: line, count: 128) + ["x"], [1], 0), (["a\nb"] + (0..<2_000).map { "r\($0)" }, [1], 0)]
        for (rules, sids, apps) in cases {
            let data = try inspection(rules: rules, sids: sids, apps: apps)
            let form = SavedForm.all[10], rust = try #require(form.rust(data, .since2001)), swift = try #require(form.swift(data, .since2001))
            #expect(try SavedFormTests.inOrder(rust) == SavedFormTests.inOrder(swift), "\(rules.count) \(sids.count) \(apps)")
        }
    }

    @Test func speedLimitsAreCutToTheirBounds() throws {
        let app = String(decoding: try JSONEncoder().encode(AppRef(name: "a")), as: UTF8.self), form = SavedForm.all[10]
        for rate in ["0", "-1", "1", "null", "68719476736", "68719476737", "9223372036854775807", "1.5", "\"1\""] {
            let data = Self.update(contents: "[]", configuration: #","speedLimits":[{"app":\#(app),"downBytesPerSecond":\#(rate),"upBytesPerSecond":\#(rate)}]"#)
            let (rust, swift) = (form.rust(data, .since2001), form.swift(data, .since2001))
            #expect(try rust.map(SavedFormTests.inOrder) == swift.map(SavedFormTests.inOrder), "\(rate)")
        }
    }


    @Test func theListsAreFilledAsSwiftFillsThem() throws {
        let texts = ["ads.example", "*.track.example", "10.0.0.0/8", "192.0.2.1", "https://a.example/x?y=1", "2001:db8::/32"].compactMap(BlocklistEntry.init)
        var incomplete = 0, filled = 0
        for seed in 0..<300 {
            let r = RandomSetup(seed: UInt64(seed))
            let folder = FileManager.default.temporaryDirectory.appendingPathComponent("filter-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: folder) }
            let store = ReferenceContentStore(directory: folder), contents = FilterForm.Contents()
            let own = folder.appendingPathExtension("own"), used = BlocklistContentStore(directory: own)
            defer { try? FileManager.default.removeItem(at: own) }
            func files() -> Set<UUID> { Set(((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []).compactMap { UUID(uuidString: String($0.dropLast(5))) }) }
            let ids = (0..<4).map { _ in UUID() }
            var saved: Set<UUID> = []
            for _ in 0..<6 {
                let lists = ids.filter { _ in r.number(below: 3) > 0 }.map { id in
                    Blocklist(id: id, name: "L", source: .builtIn(version: 1), entries: BlocklistEntries((0..<r.number(below: 5)).map { _ in r.oneOf(texts) }), updatedAt: Date(timeIntervalSinceReferenceDate: Double(r.number(below: 3)) + 0.1))
                }
                let isSaved = r.number(below: 4) == 0
                var c = FilterConfiguration(blocklists: lists)
                let sent = lists.filter { _ in r.number(below: 6) > 0 }.map { ConfigurationUpdate.Content(version: $0.version, entries: $0.entries) }
                if !isSaved || r.number(below: 2) == 0 { for i in c.blocklists.indices { c.blocklists[i].entries = [] } }
                let data = try #require(isSaved ? FilterIPC.encode(c) : FilterIPC.encode(ConfigurationUpdate(configuration: c, contents: sent)))
                let form = try FilterForm(data, isSaved: isSaved)
                if !isSaved { #expect(form.check() == .taken) }
                let swift = isSaved ? store.fill(c) : store.merge(ConfigurationUpdate(configuration: c, contents: sent))
                let ours = isSaved ? used.fill(c) : used.merge(ConfigurationUpdate(configuration: c, contents: sent))
                #expect(ours?.blocklists == swift?.blocklists, "seed \(seed)")
                #expect(Set(((try? FileManager.default.contentsOfDirectory(atPath: own.path)) ?? []).compactMap { UUID(uuidString: String($0.dropLast(5))) }) == files(), "seed \(seed)")
                #expect(contents.fill(form) == (swift != nil ? .whole : .incomplete), "seed \(seed)")
                let changes = try contents.changes()
                saved = saved.union(changes.new.keys).subtracting(changes.gone)
                #expect(saved == files(), "seed \(seed)")
                for (id, updatedAt) in changes.new { contents.wrote(id, updatedAt) }
                #expect(try contents.changes().new.isEmpty)
                guard let swift else { incomplete += 1; continue }
                filled += 1
                for (place, list) in swift.blocklists.enumerated() { #expect(form.entries(place) == Array(list.entries), "seed \(seed)") }
                let fault = store.storageFault(in: swift), missing = fault?.kind == .blocklistsMissing
                #expect(used.storageFault(in: swift)?.reason == fault?.reason, "seed \(seed)")
                #expect(!changes.missing.isEmpty == missing, "seed \(seed)")
            }
            let again = FilterForm.Contents(), other = folder.appendingPathComponent("rust")
            try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
            for id in saved {
                let file = folder.appendingPathComponent("\(id.uuidString).json")
                #expect(try again.add(Data(contentsOf: file)))
                try #require(contents.file(id)).write(to: other.appendingPathComponent("\(id.uuidString).json"))
            }
            let all = FilterConfiguration(blocklists: saved.sorted { $0.uuidString < $1.uuidString }.flatMap { id in
                (0..<3).map { Blocklist(id: id, name: "L", source: .builtIn(version: 1), updatedAt: Date(timeIntervalSinceReferenceDate: Double($0) + 0.1)) }
            })
            let form = try FilterForm(#require(FilterIPC.encode(all)), isSaved: true)
            #expect(again.fill(form) == .whole)
            let (swift, crossed) = (store.fill(all), ReferenceContentStore(directory: other).fill(all))
            #expect(BlocklistContentStore(directory: folder).fill(all).blocklists == swift.blocklists && ReferenceContentStore(directory: own).fill(all).blocklists == swift.blocklists)
            for place in all.blocklists.indices {
                #expect(form.entries(place) == Array(swift.blocklists[place].entries) && crossed.blocklists[place].entries == swift.blocklists[place].entries, "seed \(seed)")
            }
        }
        #expect(incomplete > 100 && filled > 500, "\(incomplete) \(filled)")
        let contents = FilterForm.Contents()
        #expect(!contents.add(Data("{}".utf8)) && !contents.add(Data()) && contents.file(UUID()) == nil)
    }
}
