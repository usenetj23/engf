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
    @Test func anExpressionOutOfTimeHoldsBackButNeverOpens() throws {
        let slow = "(a+)+b", host = String(repeating: "a", count: 60) + ".test"
        try #require(HostRegex(slow).outcome(host) == .timedOut)
        for (action, decides) in [(RuleAction.deny, true), (.ask, true), (.allow, false)] {
            let rule = Fx.rule(action, server: .regex(slow))
            #expect(Fx.engine([rule]).evaluate(Fx.req(host: host), now: Fx.t0).matchedRuleID == (decides ? rule.id : nil))
        }
    }

    @Test func decidesFlowsRoutedThroughAVPNByTheTunnel() {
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
        for connected in [true, false] {
            let vpn = VPNRouting(services: VPNServices([VPNService(id: service, name: "Work", interface: connected ? "utun4" : nil)]), clients: [])
            for port: UInt16 in [443, 8443] {
                let request = ConnectionRequest(app: Fx.node, host: "api.example.com", ip: "203.0.113.9", port: port, interface: .wifi)
                let judged = RoutingTable.throughVPN(request, in: engine, vpn: vpn, proxyActive: true, now: Fx.t0)?.request ?? request
                #expect(engine.evaluate(judged, now: Fx.t0).action == (connected ? .allow : .deny), "port \(port), connected \(connected)")
            }
        }
    }

    @Test func canBeAskedByManyThreadsAtOnce() async {
        let engine = RuleEngine(RuleIndexFixture.configuration(rules: 500, seed: 3, topToBottom: false))
        let requests = RuleIndexFixture.requests(count: 500, seed: 4), alone = requests.map { engine.evaluate($0, now: Fx.t0) }
        let agreed = await withTaskGroup(of: Int.self) { group in
            for _ in 0..<8 { group.addTask { zip(requests, alone).count { engine.evaluate($0, now: Fx.t0) == $1 } } }
            return await group.reduce(0, +)
        }
        #expect(agreed == 8 * requests.count)
    }
}

@Suite("Rules that cannot be read") struct RefusedRulesTests {
    private static let everything = Fx.rule(.allow)
    private static let configuration = RuleEngine.Configuration(rules: [everything], groups: [Fx.group], mode: .silentAllow)

    private func refused(filterEnabled: Bool = true) -> RuleEngine {
        var c = Self.configuration
        c.filterEnabled = filterEnabled
        return RuleEngine(c, core: RuleCore(c, countryLookup: nil) { $0.dropLast() })
    }

    @Test func aDamagedBlockIsRefusedAndAWholeOneIsNot() {
        #expect(refused().isRefused && !RuleEngine(Self.configuration).isRefused)
        let added = RuleCore(Self.configuration, countryLookup: nil) { $0 + [0] }
        #expect(added == nil)
    }

    @Test func onlyWhatTheMacNeedsGoesThrough() {
        let engine = refused()
        let dhcp = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .apple)
        let resolver = AppIdentity(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder", signing: .apple)
        var copied = resolver
        copied.signing = .adHoc
        let own = AppIdentity(name: "eNGF", bundleID: FilterIPC.appBundleID, path: "/Applications/eNGF.app/Contents/MacOS/eNGF", signing: OwnSignature.fixtureSigning)
        let allowed = [Fx.req(dhcp, host: nil, ip: "192.168.1.1", port: 67, transport: .udp), Fx.req(resolver, host: nil, ip: "192.168.1.1", port: 53, transport: .udp),
                       Fx.req(own), Fx.req(host: nil, ip: "127.0.0.1"), Fx.req(host: nil, ip: "::1", direction: .incoming)]
        for request in allowed { #expect(engine.evaluate(request, now: Fx.t0).action == .allow, "\(request)") }
        let denied = [Fx.req(), Fx.req(copied, port: 53), Fx.req(resolver, direction: .incoming), Fx.req(own, direction: .incoming), Fx.req(host: nil, ip: "192.168.1.5"),
                      Fx.req(host: nil, ip: nil), Fx.req(dhcp, port: 443)]
        for request in denied {
            let verdict = engine.evaluate(request, now: Fx.t0)
            #expect(verdict.action == .deny && verdict.wouldHave == nil && verdict.matchedRuleID == nil, "\(request)")
            #expect(ExplanationSource(verdict) == .unknown && ExplanationSource(reason: verdict.reason, ruleID: nil, action: .deny) == .unknown)
        }
        #expect(refused(filterEnabled: false).evaluate(Fx.req(), now: Fx.t0).source == .filterDisabled)
    }

    @Test func theOtherQuestionsFindNothing() {
        let engine = refused(), request = Fx.req()
        #expect(engine.applicableRules(for: request, now: Fx.t0).isEmpty && engine.extraRules(for: request).isEmpty && engine.bytePatterns(for: request).isEmpty)
        #expect(engine.speedLimit(for: request) == nil && engine.denyAllRule(at: Fx.t0) == nil && !engine.hasRelayRules && engine.explain(request, now: Fx.t0).isEmpty)
    }

    @Test func theSwitchesOfRefusedRulesStillCount() {
        var c = Self.configuration
        func strict(managed: ManagedSettings? = nil) -> Verdict { RuleEngine.strict(for: c, managed: managed).evaluate(Fx.req(), now: Fx.t0) }
        func alone() -> Verdict { RuleEngine(c, core: nil).evaluate(Fx.req(), now: Fx.t0) }
        #expect(strict().action == .deny && alone() == strict() && ExplanationSource(strict()) == .unknown)
        c.monitorOnly = true
        #expect(strict().action == .allow && strict().wouldHave == .deny && alone() == strict())
        c.lockdown = true
        #expect(strict().action == .deny && alone() == strict())
        (c.monitorOnly, c.lockdown, c.pause) = (false, false, FilterPause(until: Fx.t0 + 60))
        #expect(strict().source == .paused && alone() == strict())
        c.pause?.until = Fx.t0
        #expect(strict().action == .deny && alone() == strict())
        (c.filterEnabled, c.monitorOnly) = (false, true)
        #expect(strict().source == .filterDisabled && alone() == strict())
        let managed = ManagedSettings(mode: .silentAllow)
        #expect(strict(managed: managed).action == .deny && strict(managed: ManagedSettings(locksSettings: true)).action == .allow)
    }

    @Test func managedRulesHoldWithoutTheUsers() {
        let managed = ManagedSettings(rules: [.init(action: .allow, server: .domain("help.example"), direction: .both), .init(action: .deny, server: .host("push.example"))])
        let engine = RuleEngine.strict(for: Self.configuration, managed: managed)
        #expect(!engine.isRefused && engine.isStrict && !RuleEngine(Self.configuration).isStrict)
        #expect(engine.evaluate(Fx.req(host: "a.help.example"), now: Fx.t0).matchedRuleID != nil)
        #expect(engine.evaluate(Fx.req(host: "other.example"), now: Fx.t0).action == .deny)
        for path in ["/usr/libexec/mdmclient", "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd"] {
            var client = AppIdentity(name: "client", path: path, signing: .apple)
            #expect(engine.evaluate(Fx.req(client, host: "other.example"), now: Fx.t0).action == .allow)
            #expect(engine.evaluate(Fx.req(client, host: "push.example"), now: Fx.t0).action == .deny)
            #expect(engine.evaluate(Fx.req(client, host: nil, ip: "192.168.1.9", direction: .incoming), now: Fx.t0).action == .deny)
            for signing in [CodeSigning.adHoc, CodeSigning(kind: .developerID, signerName: "Example", teamID: "T")] {
                client.signing = signing
                #expect(engine.evaluate(Fx.req(client, host: "other.example"), now: Fx.t0).action == .deny)
            }
        }
        let ssh = Fx.req(AppIdentity(name: "sshd-session", path: "/usr/libexec/sshd-session", signing: .apple), host: nil, ip: "192.168.1.9", port: 22, direction: .incoming)
        #expect(engine.evaluate(ssh, now: Fx.t0).action == .deny)
    }

    @Test func whatARefusalLeadsToGoesByItsKind() {
        guard case .failure(let unread) = ConfigurationGate.usable(refused(), digest: "d", now: Fx.t0) else { Issue.record("accepted"); return }
        #expect(unread.kind == .onlyEssentials && unread.digest == "d")
        let inForce = RuleEngine(Self.configuration)
        var strict = InForce(), hadRules = InForce()
        strict.strict()
        _ = hadRules.built(.saved)
        let unchecked = ConfigurationFault(kind: .rejected, reason: unread.reason, digest: "d", at: Fx.t0)
        func after(_ fault: ConfigurationFault, _ state: InForce) -> (Bool, ConfigurationFault.Kind) {
            let after = state.refused(fault)
            #expect(after.fault.reason == fault.reason && after.fault.digest == "d")
            return (after.needsStrict, after.fault.kind)
        }
        #expect(after(unread, hadRules) == (false, .rejected) && after(unchecked, hadRules) == (false, .rejected))
        #expect(after(unread, InForce()) == (true, .onlyEssentials) && after(unchecked, InForce()) == (false, .rejectedFirst))
        #expect(after(unchecked, strict) == (false, .onlyEssentials))
        guard case .success = ConfigurationGate.usable(inForce, digest: "", now: Fx.t0) else { Issue.record("refused"); return }
    }

    @Test func thePreviousCopyComesBeforeNoRules() {
        func named(_ name: String) -> FilterConfiguration { FilterConfiguration(groups: [RuleGroup(name: name)]) }
        func start(building good: Set<String>, copy: FilterConfiguration?) -> (name: String?, isBuilt: Bool, fault: ConfigurationFault.Kind?, read: Bool) {
            var read = false
            let found = ConfigurationGate.firstUsable(named("main"), previous: { read = true; return copy }, build: { c in
                good.contains(c.groups[0].name) ? .success(.init(engine: RuleEngine(c), inspection: nil)) : .failure(ConfigurationFault(kind: .onlyEssentials, reason: c.groups[0].name))
            })
            if case .failure(let fault) = found.built { #expect(fault.reason == "main") }
            if let restored = found.restored { #expect(restored.reason == "main") }
            return (found.configuration.groups.first?.name, (try? found.built.get()) != nil, found.restored?.kind, read)
        }
        #expect(start(building: ["main", "copy"], copy: named("copy")) == ("main", true, nil, false))
        #expect(start(building: ["copy"], copy: named("copy")) == ("copy", true, .restoredPrevious, true))
        #expect(start(building: [], copy: named("copy")) == ("main", false, nil, true))
        #expect(start(building: ["copy"], copy: nil) == ("main", false, nil, true))
    }

    @Test func eachKindSaysWhatIsInForce() {
        func text(_ kind: ConfigurationFault.Kind) -> String { Localization.inEnglish { ConfigurationFault(kind: kind, reason: "why").summary } }
        #expect(text(.rejected).contains("previous rules stay in force") && !text(.rejectedFirst).contains("stay in force"))
        #expect(text(.onlyEssentials).hasPrefix("No rules are in force") && text(.keyUnavailable).contains("not in force"))
        for kind in [ConfigurationFault.Kind.rejected, .rejectedFirst, .onlyEssentials] {
            var watch = ConfigurationWatch()
            let update = Data("u".utf8), digest = ConfigurationWatch.digest(of: update)
            watch.sent(update, at: Fx.t0)
            watch.reported(ConfigurationFault(kind: kind, reason: "why", digest: digest))
            let resends = watch.heard(digest: "", at: Fx.t0 + 60)
            #expect(!resends && !watch.health.isInSync && watch.health.fault?.kind == kind)
        }
    }
}

@Suite("Time for regular expressions") struct ExpressionBudgetTests {
    private static let host = String(repeating: "a", count: 60) + "!"

    private func engine(_ action: RuleAction) -> RuleEngine {
        let slow = (0..<100).map { Fx.rule(action, server: .regex("(a+)+\($0)")) }
        return RuleEngine(rules: slow, groups: [Fx.group], mode: action == .allow ? .silentDeny : .silentAllow)
    }

    @Test func oneConnectionDoesNotWaitForAllOfThem() {
        for action in [RuleAction.allow, .deny] {
            let engine = engine(action)
            let start = HostRegex.clock()
            #expect(engine.evaluate(Fx.req(host: Self.host), now: Fx.t0).action == .deny)
            #expect(HostRegex.clock() - start < 4 * ExpressionBudget.total)
        }
    }

    @Test func whatIsNotRunAnyMoreCountsAsTimedOut() {
        var budget = ExpressionBudget()
        let slow = HostRegex("(a+)+$"), quick = HostRegex("b"), start = HostRegex.clock()
        #expect(budget.run(quick, on: "b") == .yes && budget.run(quick, on: "a") == .no)
        while HostRegex.clock() - start < 2 * ExpressionBudget.total { _ = budget.run(slow, on: Self.host); if budget.run(quick, on: "b") == .timedOut { break } }
        #expect(budget.run(quick, on: "b") == .timedOut && budget.run(quick, on: "a") == .timedOut)
    }
}
