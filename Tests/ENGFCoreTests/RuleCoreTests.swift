import Foundation
import Testing
@testable import ENGFCore

enum RuleCoreFixture {
    typealias Base = RuleIndexFixture
    typealias Seeded = RuleIndexFixture.Seeded

    static let closed = Schedule(name: "Closed", weekdays: [1, 2, 3, 4, 5, 6, 7], windows: [.init(start: 0, end: 1)])
    static let script = ScriptRef(path: "/Users/me/a.py", sha256: "aa", stamp: "1")
    static let tool = AppIdentity(name: "tool", path: "/opt/homebrew/Cellar/node/22.1.0/bin/node",
                                  signing: CodeSigning(kind: .developerID, teamID: Base.teams[0], cdhash: "c0de"))
    static let kinds: [NetworkInterface.Kind] = [.wifi, .ethernet, .vpn, .loopback, .other]

    static let apps: [AppIdentity] = {
        var list = Base.apps + [tool]
        var python = AppIdentity(name: "python", path: "/usr/bin/python3", signing: CodeSigning(kind: .appleSystem, cdhash: "11"))
        python.script = script; python.userID = 501
        list.append(python)
        python.script = ScriptRef(path: script.path, sha256: "bb", stamp: "1"); python.userID = 0
        list.append(python)
        var changed = Fx.node
        changed.signing.cdhash = "new"
        list.append(changed)
        list.append(AppIdentity(name: "Zażółć", path: "/Applications/Za\u{17c}\u{f3}\u{142}c\u{301}.app/x", signing: .adHoc))
        var simulated = Fx.safari
        simulated.path = "/Library/Developer/CoreSimulator/Volumes/x/Safari"
        list.append(simulated)
        var development = Fx.slack
        development.signing.isDevelopment = true; development.userID = 502
        list.append(development)
        var helper = AppIdentity(name: "nsurlsessiond", path: "/usr/libexec/nsurlsessiond", signing: .apple)
        helper.responsible = ResponsibleApp(name: "Safari", bundleID: "com.apple.Safari", path: Fx.safari.path, signing: .apple)
        helper.ancestors = [Fx.node, Fx.slack].map { ResponsibleApp(name: $0.name, bundleID: $0.bundleID, path: $0.path, signing: $0.signing) }
        list.append(helper)
        return list
    }()

    static func reference(_ r: inout Seeded) -> AppRef {
        switch r.pick(8) {
        case 0: return AppRef(name: "node", path: "/opt/homebrew/Cellar/node/*/bin/node", identifyBy: .path)
        case 1: return AppRef(name: "node", teamID: Base.teams[0], path: "/opt/homebrew/Cellar/node/*/bin/node", identifyBy: .path)
        case 2: return AppRef(name: "node", path: Fx.node.path, identifyBy: .path, pinnedHash: "old")
        case 3: return AppRef(name: "Zażółć", path: "/Applications/Zażółć.app/x", identifyBy: .path)
        default: let app = apps[r.pick(apps.count)]; return app.ref(by: r.pick(3) == 0 ? .path : .signature)
        }
    }

    static func rule(_ r: inout Seeded) -> Rule {
        var rule = Fx.rule([RuleAction.allow, .allow, .deny, .ask, .pass][r.pick(5)], app: r.pick(2) == 0 ? .app(reference(&r)) : Base.appMatcher(&r),
                           server: Base.serverMatcher(&r), port: Base.portMatcher(&r), transport: [.any, .any, .tcp, .udp, .icmp][r.pick(5)],
                           direction: [.outgoing, .outgoing, .incoming, .both][r.pick(4)], enabled: r.pick(12) != 0,
                           created: Fx.t0.addingTimeInterval(Double(r.pick(4))), group: Base.groups[[0, 0, 0, 1, 2][r.pick(5)]])
        if r.pick(10) == 0 { rule.condition.server = .network(NetworkScope.allCases[r.pick(NetworkScope.allCases.count)]) }
        if r.pick(40) == 0 { rule.condition.server = .unsupported(kind: "later", value: nil) }
        if r.pick(40) == 0 { rule.condition.server = .group(UUID()) }
        if r.pick(40) == 0 { rule.condition.app = .group(UUID()) }
        if r.pick(12) == 0 { rule.condition.geo = r.pick(2) == 0 ? .countries(["pl", "DE"]) : .except(["PL"]) }
        if r.pick(12) == 0 { rule.condition.interface = r.pick(2) == 0 ? .kind(kinds[r.pick(5)]) : .named("en0") }
        if r.pick(15) == 0 { rule.condition.owner = [.system, .user(501), .user(502)][r.pick(3)] }
        if r.pick(15) == 0 { rule.condition.verifiedOnly = true }
        if r.pick(15) == 0 { rule.condition.script = script }
        if r.pick(15) == 0 { rule.condition.via = reference(&r) }
        if rule.condition.via?.identifyBy == .signature { rule.condition.viaAnyDepth = true }
        if r.pick(15) == 0 { rule.condition.whileInterface = r.pick(2) == 0 ? .active(.vpn) : .inactive(.vpn) }
        if r.pick(15) == 0 { rule.lifetime = .until(Fx.t0.addingTimeInterval([-10, 0, 3600][r.pick(3)])) }
        if r.pick(10) == 0 { rule.scheduleID = [Base.schedule.id, closed.id, UUID()][r.pick(3)] }
        if r.pick(12) == 0 { rule.scheduledAction = RuleAction.allCases[r.pick(4)] }
        if r.pick(15) == 0 { rule.sectionScheduleID = [Base.schedule.id, closed.id, UUID()][r.pick(3)] }
        if r.pick(20) == 0 { rule.isPriority = true }
        if r.pick(5) == 0 { rule.coversHelpers = true }
        if r.pick(15) == 0 { rule.vpn = r.pick(2) == 0 ? .required : .exempt }
        if r.pick(20) == 0 { rule.exitCountry = ExitCountryRule(countries: ["PL", "CH"], whenUnknown: r.pick(2) == 0 ? .allow : .block) }
        if r.pick(25) == 0 { rule.name = "Named" }
        rule.isManaged = rule.name == "Named"
        return rule
    }

    static let ports = PortGroup(name: "Web", entries: ["80", "443/tcp", "8000-8100"])

    static func configuration(_ r: inout Seeded, rules count: Int) -> RuleEngine.Configuration {
        var rules = (0..<count).map { _ in rule(&r) }
        for i in rules.indices where r.pick(20) == 0 { rules[i].condition.port = .group(r.pick(5) == 0 ? UUID() : ports.id) }
        let lists = [Fx.blocklist(["tracker.example.net", "*.ads.example.org", "10.9.0.0/16", "198.51.100.7"], name: "Trackers"),
                     Fx.blocklist(["*.slack.com", "203.0.113.24"], name: "Browsers only", scope: .browsersOnly),
                     Fx.blocklist(["*.example.org"], name: "At times")]
        var c = RuleEngine.Configuration(rules: rules, groups: Base.groups, blocklists: lists, appGroups: [Base.appGroup, Base.taggedGroup],
                                         mode: [.alert, .silentAllow, .silentDeny][r.pick(3)])
        c.hostGroups = [Base.hostGroup, Base.ownApp]; c.portGroups = [ports]
        c.schedules = [Base.schedule, closed]
        c.listSchedules = [lists[2].id: r.pick(2) == 0 ? closed.id : Base.schedule.id]
        if r.pick(2) == 0 { c.order = (rules.map(\.id) + lists.map(\.id)).filter { _ in r.pick(20) != 0 }.sorted { $0.uuidString < $1.uuidString } }
        if r.pick(3) == 0 {
            var profile = Profile(name: "Away", enabledGroupIDs: [Base.groups[0].id], enabledBlocklistIDs: [lists[0].id])
            profile.incomingDefault = r.pick(2) == 0 ? .allow : .deny
            profile.trustsLocalNetwork = [nil, true, false][r.pick(3)]
            c.profile = profile
        }
        c.allowIncomingFromLocalNetwork = r.pick(2) == 0
        c.lockdown = r.pick(4) == 0
        c.vpnKillSwitch = r.pick(4) == 0
        c.helpersAnyProgram = r.pick(2) == 0
        c.localRanges = r.pick(2) == 0 ? ["203.0.113.0/24", "nonsense"] : []
        c.activeInterfaceKinds = [nil, [], [.wifi, .vpn]][r.pick(3)]
        c.exitCountries = [[:], [RuleEngine.Configuration.defaultExitKey: "pl"], ["en0": "DE"], ["en0": ""]][r.pick(4)]
        if r.pick(5) == 0 { c.callMode = true; c.callModeApps = [reference(&r), reference(&r)] }
        if r.pick(5) == 0 { c.dataLimited = [reference(&r), reference(&r)]; c.dataLimitUntil = Fx.t0.addingTimeInterval([-1, 600, 900_000][r.pick(3)]) }
        if r.pick(12) == 0 { c.pause = FilterPause(until: [nil, Fx.t0, Fx.t0.addingTimeInterval(60)][r.pick(3)], bootTime: Fx.t0) }
        if r.pick(25) == 0 { c.filterEnabled = false }
        return c
    }


    static let closedGroup = AppGroup(name: "Closed", members: [AppRef(name: "Safari", bundleID: "com.apple.Safari"), Fx.slack.ref()], scheduleID: closed.id, tags: ["late"])
    static let python = AppIdentity(name: "python", path: "/usr/bin/python3", signing: CodeSigning(kind: .appleSystem, cdhash: "11"))

    static let helperPaths = ["/usr/libexec/nsurlsessiond", "/usr/libexec/other"]

    static func closeRule(_ r: inout Seeded) -> Rule {
        let helper = AppRef(name: "Helper", bundleID: "com.vendor0.helper", teamID: Base.teams[0])
        var pinned = python.ref(by: .path)
        pinned.pinnedHash = "another build"
        let app: [AppMatcher] = [.any, .any, .app(Fx.slack.ref()), .app(Fx.safari.ref()), .group(closedGroup.id), .tag("late"), .app(helper), .app(pinned),
                                 .app(AppRef(name: "helper", path: helperPaths[0], identifyBy: .path)), .app(AppRef(name: "helper", path: helperPaths[1], identifyBy: .path))]
        var rule = Fx.rule(RuleAction.allCases[r.pick(4)], app: app[r.pick(app.count)], server: [.any, .any, .host("api.example.net"), .domain("example.net")][r.pick(4)],
                           direction: .both, created: Fx.t0.addingTimeInterval(Double(r.pick(2))), group: Base.groups[0])
        rule.coversHelpers = r.pick(2) == 0
        if r.pick(6) == 0 { rule.vpn = .required }
        if r.pick(6) == 0 { rule.exitCountry = ExitCountryRule(countries: ["CH"]) }
        if r.pick(5) == 0 { rule.condition.script = script }
        if r.pick(6) == 0 { rule.condition.owner = .system }
        return rule
    }

    static func closeConfiguration(_ r: inout Seeded) -> RuleEngine.Configuration {
        var c = RuleEngine.Configuration(rules: (0..<(1 + r.pick(6))).map { _ in closeRule(&r) }, groups: Base.groups,
                                         blocklists: [Fx.blocklist(["api.example.net", "*.example.net"])], appGroups: [closedGroup], mode: .silentAllow)
        c.schedules = [closed]
        if r.pick(4) == 0 { c.blocklists = [] }
        return c
    }

    static func closeRequests() -> [ConnectionRequest] {
        var list = [Fx.slack, Fx.safari, python]
        for parent in [Fx.slack, Fx.safari] {
            for path in helperPaths {
                var started = AppIdentity(name: "helper", path: path, signing: .apple)
                started.responsible = ResponsibleApp(name: parent.name, bundleID: parent.bundleID, path: parent.path, signing: parent.signing)
                list.append(started)
            }
        }
        for (running, user) in [(script, 499), (ScriptRef(path: script.path, sha256: "bb", stamp: "1"), 500), (ScriptRef(path: script.path, sha256: nil, stamp: "1"), 501)] {
            var app = python
            app.script = running; app.userID = UInt32(user)
            list.append(app)
        }
        list.append(AppIdentity(name: "App", bundleID: "com.vendor0.app", path: "/Applications/App.app/x", helperBundleID: "com.vendor0.helper",
                                signing: .developer("Dev", team: Base.teams[0])))
        return list.flatMap { app in ["api.example.net", "www.example.net", "other.test"].map { Fx.req(app, host: $0) } }
    }

    static func requests(_ r: inout Seeded, count: Int) -> [ConnectionRequest] {
        let addresses = ["127.0.0.1", "::1", "224.0.0.251", "ff02::fb", "ff02::1", "255.255.255.255", "169.254.3.4", "fe80::1", "fd00::1", "172.16.0.1",
                         "172.32.0.1", "192.168.1.9", "203.0.113.24", "::ffff:10.1.2.3", "not an address"]
        return Base.requests(count: count, seed: r.next()).map { request in
            var request = request
            request.app = apps[r.pick(apps.count)]
            let kind = kinds[[0, 0, 0, 1, 2, 3, 4][r.pick(7)]]
            request.interface = NetworkInterface(name: ["en0", "utun3", "lo0"][r.pick(3)], kind: kind)
            if r.pick(2) == 0 { request.ip = addresses[r.pick(addresses.count)] }
            if r.pick(15) == 0 { request.host = ["", ".", "example.org.", "Example.ORG", "com", "a..example.org", ".example.org"][r.pick(7)] }
            if r.pick(15) == 0 { request.transport = r.pick(2) == 0 ? .quic : .icmp }
            if r.pick(15) == 0 { request.transport = .udp; request.port = r.pick(2) == 0 ? 67 : 547 }
            request.onSubnetBroadcast = r.pick(15) == 0
            return request
        }
    }
}

@Suite("Rust rule engine") struct RuleCoreTests {
    private static let lookup: @Sendable (String) -> String? = { ip in ip.hasPrefix("203.") ? "PL" : ip.hasPrefix("198.") ? "de" : nil }

    @Test(arguments: [(400, 12), (40, 250), (40, 3)])
    func givesTheSwiftEnginesVerdict(configurations: Int, rules: Int) throws {
        var r = RuleCoreFixture.Seeded(state: UInt64(rules)), sources = Set<String>(), deciding = Set<UUID>()
        for _ in 0..<configurations {
            let configuration = RuleCoreFixture.configuration(&r, rules: rules)
            let engine = RuleEngine(configuration, countryLookup: Self.lookup)
            let core = try #require(RuleCore(engine))
            for request in RuleCoreFixture.requests(&r, count: 150) {
                let isOpen = r.pick(8) == 0
                let expected = engine.decideInSwift(request, now: Fx.t0, isOpen: isOpen)
                let verdict = core.decide(request, now: Fx.t0, isOpen: isOpen)
                if verdict != expected { Issue.record("\(request)\nSwift: \(expected)\nRust: \(String(describing: verdict))"); return }
                sources.insert(String("\(expected.source)".prefix { $0 != "(" }))
                if let id = expected.matchedRuleID { deciding.insert(id) }
            }
        }
        if configurations > 100 {
            #expect(sources.isSuperset(of: ["rule", "blocklist", "modeDefault", "incomingDefault", "filterDisabled", "systemEssential", "localNetworkIncoming",
                                            "paused", "lockdown", "vpnKillSwitch", "callMode", "dataLimit"]))
        }
        #expect(deciding.count > (rules > 100 ? 200 : configurations / 5))
    }

    @Test func breaksTiesAsTheSwiftEngineDoes() throws {
        var r = RuleCoreFixture.Seeded(state: 77)
        let requests = RuleCoreFixture.closeRequests()
        for _ in 0..<4_000 {
            let engine = RuleEngine(RuleCoreFixture.closeConfiguration(&r))
            let core = try #require(RuleCore(engine))
            for request in requests {
                let expected = engine.decideInSwift(request, now: Fx.t0), verdict = core.decide(request, now: Fx.t0)
                if verdict != expected { Issue.record("\(request)\nSwift: \(expected)\nRust: \(String(describing: verdict))"); return }
            }
        }
    }

    @Test func anExpressionOutOfTimeHoldsBackButNeverOpens() throws {
        let slow = "(a+)+b", host = String(repeating: "a", count: 60) + ".test"
        try #require(HostRegex(slow).outcome(host) == .timedOut)
        for (action, decides) in [(RuleAction.deny, true), (.ask, true), (.allow, false)] {
            let rule = Fx.rule(action, server: .regex(slow)), engine = Fx.engine([rule])
            let verdict = try #require(RuleCore(engine)).decide(Fx.req(host: host), now: Fx.t0)
            #expect(verdict?.matchedRuleID == (decides ? rule.id : nil) && verdict == engine.decideInSwift(Fx.req(host: host), now: Fx.t0))
        }
    }

    @Test func agreesOnFlowsRoutedThroughAVPN() throws {
        let service = "6A1F3C2E-0B7D-4E59-9C1A-2B3D4E5F6071"
        var routed = Fx.rule(.allow, app: .app(AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)))
        routed.routeVia = .vpn(serviceID: service)
        routed.routeIfUnavailable = .block
        var guarded = Fx.rule(.allow, app: .app(AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)), port: .single(8443))
        guarded.vpn = .required
        var configuration = RuleEngine.Configuration(rules: [routed, guarded], groups: [Fx.group], mode: .silentAllow)
        configuration.vpnKillSwitch = true
        configuration.routingEnabled = true
        configuration.routeViaVPN = true
        let engine = RuleEngine(configuration)
        let core = try #require(RuleCore(engine))
        for connected in [true, false] {
            let vpn = VPNRouting(services: VPNServices([VPNService(id: service, name: "Work", interface: connected ? "utun4" : nil)]), clients: [])
            for port: UInt16 in [443, 8443] {
                let request = ConnectionRequest(app: Fx.node, host: "api.example.com", ip: "203.0.113.9", port: port, interface: .wifi)
                let judged = RoutingTable.throughVPN(request, in: engine, vpn: vpn, proxyActive: true, now: Fx.t0)?.request ?? request
                let expected = engine.decideInSwift(judged, now: Fx.t0), verdict = core.decide(judged, now: Fx.t0)
                #expect(verdict == expected)
                #expect(expected.action == (connected ? .allow : .deny), "port \(port), connected \(connected)")
            }
        }
    }

    @Test func agreesOnManyRules() throws {
        for (seed, topToBottom) in [(UInt64(11), false), (23, true)] {
            let engine = RuleEngine(RuleIndexFixture.configuration(rules: 3_000, seed: seed, topToBottom: topToBottom), countryLookup: Self.lookup)
            let core = try #require(RuleCore(engine))
            for request in RuleIndexFixture.requests(count: 2_000, seed: seed &+ 5) {
                let expected = engine.decideInSwift(request, now: Fx.t0), verdict = core.decide(request, now: Fx.t0)
                if verdict != expected { Issue.record("\(request)\nSwift: \(expected)\nRust: \(String(describing: verdict))"); return }
            }
        }
    }

    @Test func canBeAskedByManyThreadsAtOnce() async throws {
        let engine = RuleEngine(RuleIndexFixture.configuration(rules: 500, seed: 3, topToBottom: false))
        let core = try #require(RuleCore(engine)), requests = RuleIndexFixture.requests(count: 500, seed: 4)
        let agreed = await withTaskGroup(of: Int.self) { group in
            for _ in 0..<8 { group.addTask { requests.count { core.decide($0, now: Fx.t0) == engine.decideInSwift($0, now: Fx.t0) } } }
            return await group.reduce(0, +)
        }
        #expect(agreed == 8 * requests.count)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_RULES_DB"] != nil))
    func agreesOnARealDatabase() async throws {
        let path = try #require(ProcessInfo.processInfo.environment["ENGF_RULES_DB"])
        let store = try Store(location: .file(URL(fileURLWithPath: path)))
        let snapshot = try await store.loadSnapshot()
        func saved<T: Decodable>(_ key: String, _ type: T.Type) async throws -> [T] {
            try await store.setting(key).flatMap { try? JSONDecoder().decode([T].self, from: Data($0.utf8)) } ?? []
        }
        var configuration = RuleEngine.Configuration(rules: snapshot.rules, groups: snapshot.groups, blocklists: snapshot.blocklists, appGroups: snapshot.appGroups)
        configuration.hostGroups = try await saved(StoreKey.hostGroups, HostGroup.self)
        configuration.portGroups = try await saved(StoreKey.portGroups, PortGroup.self)
        configuration.schedules = try await saved(StoreKey.schedules, Schedule.self)
        let requests = snapshot.connections.map { ConnectionRequest(app: $0.app, endpoint: $0.endpoint, direction: $0.direction, interface: $0.interface) }
        let clock = ContinuousClock(), now = Date()
        for order in [nil, snapshot.rules.map(\.id) + snapshot.blocklists.map(\.id)] {
            configuration.order = order
            let engine = RuleEngine(configuration, countryLookup: Self.lookup)
            var core: RuleCore?
            let build = clock.measure { core = RuleCore(engine) }
            let rust = try #require(core)
            var different = 0, sources: [String: Int] = [:]
            for request in requests {
                let expected = engine.decideInSwift(request, now: now)
                if rust.decide(request, now: now) != expected { different += 1 }
                sources[String("\(expected.source)".prefix { $0 != "(" }), default: 0] += 1
            }
            #expect(different == 0)
            let inSwift = clock.measure { for request in requests { _ = engine.decideInSwift(request, now: now) } }
            let inRust = clock.measure { for request in requests { _ = rust.decide(request, now: now) } }
            print("RULES \(snapshot.rules.count) rules, \(requests.count) connections, different \(different), \(sources), build \(build), each: Swift \(inSwift / requests.count), Rust \(inRust / requests.count)")
        }
    }
}
