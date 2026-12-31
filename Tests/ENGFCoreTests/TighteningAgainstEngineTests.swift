import Foundation
import Testing
@testable import ENGFCore

@Suite("Harmless edits let nothing more through") struct TighteningAgainstEngineTests {
    private typealias Random = RuleIndexFixture.Seeded

    private static let group = RuleGroup(name: "Main")
    private static let open = Schedule(name: "Open"), closed = UUID()
    private static let work = "6A1F3C2E-0B7D-4E59-9C1A-2B3D4E5F6071"
    private static let vpn = VPNRouting(services: VPNServices([VPNService(id: work, name: "Work", interface: "utun4")]), clients: [])
    private static let team = "ABCDE12345"
    private static let editor = AppRef(name: "Editor", bundleID: "com.vendor.editor", teamID: team)
    private static let script = ScriptRef(path: "/tmp/job.py", sha256: "aa")
    private static let tagged = AppGroup(name: "Editors", members: [editor], tags: ["work"])
    private static let servers = HostGroup(name: "Servers", entries: ["*.example.org", "203.0.113.0/24", "not a server!", "/["])
    private static let unreadable = HostGroup(name: "Later", entries: ["?? ??"])

    private static let apps: [AppIdentity] = {
        let main = AppIdentity(name: "Editor", bundleID: "com.vendor.editor", path: "/Applications/Editor.app/Contents/MacOS/Editor", signing: .developer("Vendor", team: team))
        let tool = AppIdentity(name: "tool", path: "/Applications/Editor.app/Contents/Resources/tool", signing: .adHoc, containerBundleID: "com.vendor.editor")
        var started = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple), other = started
        started.responsible = ResponsibleApp(main)
        other.responsible = ResponsibleApp(tool)
        let simulated = AppIdentity(name: "Editor", bundleID: "com.vendor.editor", path: "/Library/Developer/CoreSimulator/Editor.app/Editor", signing: .developer("Vendor", team: team))
        var python = AppIdentity(name: "python3", path: "/usr/bin/python3", signing: .apple), changed = python
        python.script = script
        changed.script = ScriptRef(path: "/tmp/job.py", sha256: "bb")
        var broken = main, unknown = main, started2 = started
        broken.signing = CodeSigning(kind: .unsigned)
        unknown.signing = CodeSigning(kind: .unsigned)
        broken.signing.claimed = ClaimedSigner(identifier: "com.vendor.editor", teamID: team, status: 1)
        started2.responsible = ResponsibleApp(broken)
        var daemon = python
        daemon.userID = 0
        return [main, tool, started, other, simulated, python, changed, broken, broken, unknown, started2, daemon]
    }()

    private static func maybe<T>(_ r: inout Random, _ one: Int, _ value: T) -> T? { r.pick(one) == 0 ? value : nil }

    private static func rule(_ r: inout Random) -> Rule {
        let who: [AppMatcher] = [.any, .any, .app(editor), .app(editor), .group(tagged.id), .tag("work"), .app(AppRef(name: "python3", path: "/usr/bin/python3", identifyBy: .path)),
                                 .developer(DeveloperRef(teamID: team, name: "Vendor")), .appleServices]
        let places: [ServerMatcher] = [.any, .any, .any, .host("a.example.org"), .domain("example.org"), .cidr(CIDR("203.0.113.0/24")!), .group(servers.id), .group(unreadable.id),
                                       .regex("^[ab]\\.example\\.org$")]
        var condition = RuleCondition(app: who[r.pick(who.count)], server: places[r.pick(places.count)], port: r.pick(4) == 0 ? .single(443) : .any, direction: r.pick(4) == 0 ? .both : .outgoing)
        condition.via = maybe(&r, 8, editor)
        condition.script = maybe(&r, 8, script)
        condition.owner = maybe(&r, 10, r.pick(2) == 0 ? .system : .user(501))
        condition.verifiedOnly = r.pick(4) == 0
        let actions: [RuleAction] = [.allow, .allow, .deny, .ask]
        var rule = Rule(action: actions[r.pick(4)], condition: condition, isEnabled: r.pick(12) != 0, createdAt: Fx.t0.addingTimeInterval(Double(r.pick(5))),
                        lifetime: r.pick(6) == 0 ? .until(Fx.t0.addingTimeInterval(r.pick(2) == 0 ? -5 : 5)) : .forever, groupID: group.id, isPriority: r.pick(4) == 0)
        rule.scheduleID = maybe(&r, 4, r.pick(2) == 0 ? open.id : closed)
        rule.scheduledAction = rule.scheduleID == nil ? nil : maybe(&r, 2, [RuleAction.allow, .deny, .ask, .pass][r.pick(4)])
        (rule.coversHelpers, rule.blocksUnlessAllowed) = (maybe(&r, 5, true), maybe(&r, 3, true))
        rule.vpn = maybe(&r, 7, r.pick(2) == 0 ? .required : .exempt)
        rule.exitCountry = maybe(&r, 10, ExitCountryRule(countries: [["PL"], ["CH"]][r.pick(2)], whenUnknown: r.pick(2) == 0 ? .allow : .block))
        rule.sectionScheduleID = maybe(&r, 12, r.pick(3) == 0 ? closed : open.id)
        rule.exceptionForBlocklistID = maybe(&r, 8, list.id)
        rule.extras = maybe(&r, 8, [RuleExtras(capture: true, alert: true), RuleExtras(hostGroupID: servers.id), RuleExtras(appGroupID: tagged.id)][r.pick(3)])
        rule.routeVia = maybe(&r, 5, [.interface(name: "en5"), .vpn(serviceID: work), .socks5(host: "127.0.0.1", port: 1080)][r.pick(3)])
        rule.routeIfUnavailable = rule.routeVia == nil ? nil : maybe(&r, 2, .block)
        rule.serviceClass = maybe(&r, 12, .background)
        return rule
    }

    private static func edited(_ rule: Rule, _ r: inout Random) -> Rule {
        var next = rule
        for _ in 0...r.pick(3) {
            switch r.pick(6) {
            case 0, 1: next.action = [RuleAction.allow, .ask, .deny][r.pick(3)]
            case 2: next.isPriority.toggle()
            case 3: next.lifetime = r.pick(2) == 0 ? .forever : .until(Fx.t0.addingTimeInterval(9))
            case 4: next.isEnabled.toggle()
            default: next.notes = "looked at"
            }
        }
        return next
    }

    private static func request(_ r: inout Random) -> ConnectionRequest {
        ConnectionRequest(app: apps[r.pick(apps.count)], host: [nil, "a.example.org", "b.example.org", "c.example.net"][r.pick(4)], ip: ["203.0.113.7", "198.51.100.9"][r.pick(2)],
                          port: r.pick(2) == 0 ? 443 : 80, direction: r.pick(6) == 0 ? .incoming : .outgoing, interface: r.pick(4) == 0 ? NetworkInterface(name: "utun4", kind: .vpn) : .wifi, localPort: 443)
    }

    private static func outcome(_ request: ConnectionRequest, _ engine: RuleEngine) -> (held: Int, route: RouteDecision?) {
        let through = RoutingTable.throughVPN(request, in: engine, vpn: vpn, proxyActive: true, now: Fx.t0)?.request ?? request
        let verdict = engine.evaluate(through, now: Fx.t0)
        let alone = engine.withoutApp(verdict, app: request.app, endpoint: Endpoint(host: request.host, ip: request.ip ?? "", port: request.port, transport: request.transport), direction: request.direction)
        let held = switch (verdict.action, alone.action) { case (.deny, _): denied; case (.ask, .deny): 2; case (.ask, _): 1; default: 0 }
        return (held, RoutingTable.route(for: request, in: engine, now: Fx.t0, vpn: vpn))
    }

    private static let denied = 3

    @Test func anAllowThatHoldsABrokenProgramToTheVPNKeepsItsAction() {
        let wide = Rule(action: .allow, condition: RuleCondition(), createdAt: Fx.t0, groupID: Self.group.id), broken = Self.apps[7]
        for isByCountry in [false, true] {
            var old = Rule(action: .allow, condition: RuleCondition(server: .domain("example.org")), createdAt: Fx.t0, groupID: Self.group.id)
            old.condition.verifiedOnly = true
            if isByCountry { old.exitCountry = ExitCountryRule(countries: ["PL"], whenUnknown: .block) } else { old.vpn = .required }
            func verdict(_ rule: Rule, _ app: AppIdentity) -> RuleAction {
                RuleEngine(rules: [rule, wide], groups: [Self.group], mode: .silentAllow).evaluate(ConnectionRequest(app: app, host: "a.example.org", ip: "203.0.113.7", port: 443), now: Fx.t0).action
            }
            for action in [RuleAction.ask, .deny] {
                var new = old
                new.action = action
                #expect(verdict(old, broken) == .deny && verdict(new, broken) == .allow, "the hole this keeps shut")
                #expect(RuleTightening.mayLoosen(old, to: new) && !RuleTightening.onlyTightens(old, to: new))
                (new.condition.verifiedOnly, old.condition.verifiedOnly) = (false, false)
                #expect(!RuleTightening.mayLoosen(old, to: new) && verdict(new, broken) == .deny)
                old.condition.verifiedOnly = true
            }
        }
    }

    @Test func aNewerPlainQuestionLeavesTheDecisionToTheStrictOne() {
        for isPriority in [false, true] {
            var strict = Rule(action: .ask, condition: RuleCondition(), createdAt: Fx.t0, groupID: Self.group.id, isPriority: isPriority)
            strict.blocksUnlessAllowed = true
            var newer = Rule(action: .allow, condition: RuleCondition(), createdAt: Fx.t0.addingTimeInterval(60), groupID: Self.group.id, isPriority: isPriority)
            let request = ConnectionRequest(app: Self.apps[0], host: "a.example.org", ip: "203.0.113.7", port: 443)
            func held(_ rule: Rule) -> Int { Self.outcome(request, RuleEngine(rules: [strict, rule], groups: [Self.group], mode: .alert)).held }
            let before = held(newer), old = newer
            newer.action = .ask
            #expect(before == 2 && held(newer) == 2 && !RuleTightening.mayLoosen(old, to: newer))
        }
    }

    @Test(arguments: [false, true]) func whatWasRefusedStaysRefused(topToBottom: Bool) {
        var r = Random(state: topToBottom ? 71 : 17), tried = 0, stricter = 0, routed = 0
        for _ in 0..<Self.worlds {
            let old = Self.rule(&r), new = Self.edited(old, &r)
            let isTurnedOn = !old.isEnabled && new.isEnabled
            guard old != new, !RuleTightening.mayLoosen(old, to: new) || (!isTurnedOn && RuleTightening.onlyTightens(old, to: new)) else { continue }
            tried += 1
            let others = (0..<r.pick(5)).map { _ in Self.rule(&r) }, place = r.pick(others.count + 1)
            func engine(_ rule: Rule) -> RuleEngine {
                let rules = Array(others[..<place]) + [rule] + Array(others[place...])
                var configuration = RuleEngine.Configuration(rules: rules, groups: [Self.group], blocklists: [Self.list, Self.reporting], appGroups: [Self.tagged], mode: mode)
                (configuration.schedules, configuration.routingEnabled, configuration.routeViaVPN) = ([Self.open], true, true)
                (configuration.vpnKillSwitch, configuration.lockdown) = (isKillSwitchOn, isLockdown)
                (configuration.hostGroups, configuration.helpersAnyProgram, configuration.deniesWithoutApp) = ([Self.servers, Self.unreadable], isAnyHelper, isShut)
                configuration.exitCountries = exits
                if topToBottom { configuration.order = rules.map(\.id) + [Self.list.id, Self.reporting.id] }
                return RuleEngine(configuration)
            }
            let mode = [OperatingMode.silentDeny, .alert, .silentAllow][r.pick(3)], isKillSwitchOn = r.pick(5) == 0, isLockdown = r.pick(12) == 0
            let isAnyHelper = r.pick(3) == 0, isShut = r.pick(6) == 0, exits = [[:], ["": "PL"], ["": "CH", "utun4": "PL"]][r.pick(3)]
            let before = engine(old), after = engine(new)
            for _ in 0..<16 {
                let request = Self.request(&r), was = Self.outcome(request, before), now = Self.outcome(request, after)
                stricter += now.held > was.held ? 1 : 0
                routed += was.route != nil ? 1 : 0
                let isHeld = now.held >= was.held && (now.held == Self.denied || now.route == was.route)
                #expect(isHeld, "\(old)\n\(new)\nbeside \(others)\n\(request.app.name) \(request.host ?? "") \(was) \(now)")
                if !isHeld { return }
            }
        }
        #expect(tried > Self.worlds / 8 && stricter > tried / 8 && routed > tried / 8, "\(tried) \(stricter) \(routed)")
    }

    private static let list = Fx.blocklist(["b.example.org", "203.0.113.0/24"], name: "List")
    private static let reporting = {
        var list = Fx.blocklist(["a.example.org", "198.51.100.9"], name: "Reporting", enabled: false)
        list.reportsOnly = true
        return list
    }()
    private static let worlds = ProcessInfo.processInfo.environment["ENGF_TIGHTENING_WORLDS"].flatMap(Int.init) ?? 12_000
}
