import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Local models: what is in force") struct LocalModelForceTests {
    static let ollama = AppIdentity(name: "ollama", path: "/opt/example/bin/ollama", signing: .adHoc)

    static func model(_ app: AppIdentity = ollama) -> AppModel {
        let m = AppModel(store: AppModel.memoryStore(), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.status = .active
        m.updateSettings { $0.commandLineMayChange = true }
        var flow = T.flow(app, host: "registry.example", ip: "198.51.100.1", sent: 4_096, recv: 9_000_000)
        flow.isLive = false
        m.handle(.opened(flow))
        m.refreshConnections()
        return m
    }

    private func found(_ m: AppModel) async throws -> LocalModelReport.Row {
        try #require(await m.localModelReport(.h24).rows.first)
    }

    private func state(_ m: AppModel) async throws -> LocalModelSwitch { m.localModelSwitch(of: try await found(m)) }

    private func marked(_ m: AppModel) throws -> Rule { try #require(m.rules.first { $0.mark == .limitedModel }) }

    private func isLimited(_ m: AppModel) async throws -> Bool? {
        let request = try #require(ControlRequest(arguments: ["ai", "models", "--range", "h24", "--json"]))
        let rows = try #require(try JSONSerialization.jsonObject(with: Data(await m.handleControl(request).output.utf8)) as? [[String: Any]])
        return rows.first?["outgoing-blocked"] as? Bool
    }

    @Test(arguments: ["group", "profile", "section", "other Mac", "monitoring", "filter"])
    func limitedMeansInForce(_ how: String) async throws {
        let m = Self.model(), model = try await found(m)
        m.setLocalModelLimited(true, model)
        #expect(try await isLimited(m) == true)
        let group = try #require(m.group(id: try marked(m).groupID))
        switch how {
        case "group": m.setGroupEnabled(group.id, false)
        case "profile": m.editProfile(try #require(m.activeProfileID)) { $0.enabledGroupIDs.remove(group.id) }
        case "section":
            let section = m.addSeparator(name: "Mine", color: .blue).id
            m.assign([try marked(m).id], toSeparator: section)
            m.setSeparator(section, active: false)
        case "other Mac":
            var rule = try marked(m)
            rule.machineID = "another"
            m.updateRule(rule)
        case "monitoring": m.status = .monitoringOnly
        default: m.status = .off
        }
        #expect(try await isLimited(m) == false)
    }

    @Test func switchingOnGoesWhereItIsInForce() async throws {
        let m = Self.model(), model = try await found(m)
        let mine = try #require(m.defaultGroup)
        m.setGroupEnabled(mine.id, false)
        _ = m.addGroup(name: "Other")
        m.setLocalModelLimited(true, model)
        #expect(m.group(id: try marked(m).groupID)?.isEnabled == true)
        #expect(try await isLimited(m) == true)
    }

    @Test func aRuleWithoutItsPriorityIsNotTheSame() async throws {
        let m = Self.model(), model = try await found(m)
        m.setLocalModelLimited(true, model)
        var rule = try marked(m)
        rule.isPriority = false
        m.updateRule(rule)
        #expect(m.localModelSwitch(of: model).decision.state == .off)
        m.setLocalModelLimited(false, model)
        #expect(m.rules.contains { $0.id == rule.id }, "changed by hand, so it is not deleted")
        m.setLocalModelLimited(true, model)
        #expect(try marked(m).isPriority)
        #expect(m.rules.count { $0.mark == .limitedModel } == 1)
    }

    @Test func anAllowForAServerNeverSeenIsNamedToo() async throws {
        let m = Self.model(), row = try #require(await m.localModelReport(.h24).rows.first)
        m.setLocalModelLimited(true, row)
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(Self.ollama.ref()), server: .host("other.example")),
                       groupID: try #require(m.defaultGroup).id, isPriority: true))
        #expect(m.localModelSwitch(of: row).stillAllowed.contains { $0.contains("other.example") })
    }

    @Test func aRuleOfAnEarlierIdentityStaysRemovable() async throws {
        let signed = AppIdentity(name: "Ollama", bundleID: "com.electron.ollama", path: "/Applications/Example/Ollama.app/Contents/MacOS/Ollama",
                                 signing: .developer("Example", team: "TEAM123"))
        let m = Self.model(signed)
        m.setLocalModelLimited(true, try await found(m))
        let before = try marked(m).id
        m.clearHistory()
        var moved = signed
        moved.signing = .developer("Another", team: "OTHER12345")
        m.handle(.opened(T.flow(moved, host: "registry.example", ip: "198.51.100.1")))
        m.refreshConnections()
        m.setLocalModelLimited(false, try await found(m))
        #expect(!m.rules.contains { $0.id == before })
    }

    @Test(arguments: [true, false]) func theRuleGoesOnTopAlsoOutOfASection(_ inSection: Bool) async throws {
        let m = Self.model(), row = try await found(m)
        let first = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(Self.ollama.ref()), server: .host("registry.example")),
                                                groupID: m.addGroup(name: "Other").id, isPriority: true)))
        let mine = try #require(m.defaultGroup)
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .host("site.example")), groupID: mine.id))
        if inSection { m.assignGroups([mine.id], toSeparator: m.addSeparator(name: "Mine", color: .blue).id) }
        m.setTopToBottom(true)
        #expect(m.evaluationOrder?.first == first.id)
        m.setLocalModelLimited(true, row)
        #expect(m.evaluationOrder?.first == (try marked(m).id))
        #expect(try await isLimited(m) == true)
        var rule = try marked(m)
        m.moveInOrder([rule.id], before: nil, separator: inSection ? m.ruleSeparators.first?.id : nil)
        #expect(try await state(m).decision.reason == .stillAllowed)
        rule.isEnabled = false
        m.updateRule(rule)
        m.setLocalModelLimited(true, row)
        #expect(m.evaluationOrder?.first == rule.id)
        #expect(try await isLimited(m) == true)
    }

    @Test func aRuleIsFoundBehindOtherPrograms() async throws {
        let m = Self.model(T.browser)
        let model = try #require(LocalModels(among: [.init(Self.ollama)]).models.first)
        let group = try #require(m.defaultGroup), wanted = try #require(LocalModelLimit.rule(for: model, groupID: group.id))
        let rule = try #require(m.addRule(wanted))
        #expect(try await found(m).rules == [rule.id])
    }

    @Test func aSectionThatIsOffDoesNotTakeTheRule() async throws {
        let m = Self.model(), row = try await found(m)
        let mine = try #require(m.defaultGroup), section = m.addSeparator(name: "Mine", color: .blue).id
        m.assignGroups(m.groups.map(\.id), toSeparator: section)
        m.setSeparator(section, active: false)
        #expect(m.localModelSwitch(of: row).decision.reason == .noGroup)
        m.setLocalModelLimited(true, row)
        #expect(!m.rules.contains { $0.mark == .limitedModel })
        m.setSeparator(section, active: true)
        m.setLocalModelLimited(true, row)
        #expect(m.localModelSwitch(of: row).isHeld)
        #expect(try marked(m).groupID == mine.id)
    }

    @Test func aRuleSwitchedOffComesBackWhereItIsInForce() async throws {
        let m = Self.model(), row = try await found(m)
        _ = m.addGroup(name: "Other")
        m.setLocalModelLimited(true, row)
        var rule = try marked(m)
        rule.isEnabled = false
        m.updateRule(rule)
        m.setGroupEnabled(rule.groupID, false)
        m.setLocalModelLimited(true, try await found(m))
        #expect(try marked(m).id == rule.id)
        #expect(try await state(m).isHeld)
    }

    @Test func whatWasLetThroughBeforeIsNotBlocked() async throws {
        let m = Self.model()
        m.setLocalModelLimited(true, try await found(m))
        await m.settleVerdicts()
        #expect(m.connections.first?.isDenied == true)
        #expect(try await found(m).total?.blocked == 0)
    }

    @Test func aConnectionThatIsStillOpenIsNamed() async throws {
        let m = Self.model()
        var flow = T.flow(Self.ollama, host: "open.example", ip: "198.51.100.8", sent: 1, recv: 1)
        flow.isLive = true
        m.handle(.opened(flow))
        m.refreshConnections()
        m.setLocalModelLimited(true, try await found(m))
        await m.settleVerdicts()
        let open = try await state(m)
        #expect(open.isOn && !open.isHeld && open.decision.reason == .stillOpen && open.stillOpen == ["ollama: open.example"])
        #expect(try await isLimited(m) == false)
    }

    @Test func eachReasonHasAText() async throws {
        let m = Self.model(), row = try await found(m)
        m.setLocalModelLimited(true, row)
        m.pauseProtection(for: 60)
        #expect(try await state(m).decision.reason == .notFiltering)
        let output = try await m.controlLocalModels(ControlCall(path: ["ai", "models"]))
        #expect(output.contains("not-filtering"))
        let texts = LocalModelLimit.Reason.allCases.map(row.text(of:))
        #expect(texts[0].isEmpty && Set(texts).count == texts.count)
    }


    nonisolated private static let first: [(String, RuleCondition)] = [
        ("port", .init(server: .any, port: .single(80))), ("range", .init(server: .any, port: .range(8_000, 8_010))),
        ("udp", .init(server: .any, port: .single(53), transport: .udp)), ("icmp", .init(server: .any, transport: .icmp)),
        ("local network", .init(server: .network(.localNetwork), port: .single(445))),
        ("expression", .init(server: .regex(".*[.]other"))), ("country", .init(server: .any, geo: .countries(["DE"]))),
    ]

    @Test(arguments: first.map(\.0)) func aRuleThatLetsItOutUnseenIsNoticed(_ how: String) async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        var condition = try #require(Self.first.first { $0.0 == how }).1
        condition.app = .app(Self.ollama.ref())
        var rule = try #require(m.addRule(Rule(action: .allow, condition: condition, groupID: group.id, isPriority: true)))
        let state = m.localModelSwitch(of: row)
        #expect(!state.isHeld && state.decision.reason == .stillAllowed, "\(state.stillAllowed)")
        #expect(try await isLimited(m) == false)
        #expect(state.stillAllowed.isEmpty == ["expression", "country"].contains(how), "\(state.stillAllowed)")
        rule.isEnabled = false
        m.updateRule(rule)
        #expect(m.localModelSwitch(of: row).isHeld)
        (rule.isEnabled, rule.condition.app) = (true, .app(T.browser.ref()))
        m.updateRule(rule)
        #expect(m.localModelSwitch(of: row).isHeld)
        (rule.condition.app, rule.condition.direction) = (.app(Self.ollama.ref()), .incoming)
        m.updateRule(rule)
        #expect(m.localModelSwitch(of: row).isHeld)
        let other = m.addGroup(name: "Off")
        (rule.condition.direction, rule.groupID) = (.outgoing, other.id)
        m.updateRule(rule)
        m.setGroupEnabled(other.id, false)
        #expect(m.localModelSwitch(of: row).isHeld)
    }


    nonisolated private static let partly: [(String, RuleCondition, [RuleCondition])] = [
        ("port range", .init(port: .range(8_000, 8_010)), [.init(port: .single(8_000)), .init(port: .single(8_010))]),
        ("local network", .init(server: .network(.localNetwork)), [.init(server: .network(.localNetwork), port: .single(443))]),
        ("address range", .init(server: .cidr(CIDR("198.18.0.0/16")!)), [.init(server: .cidr(CIDR("198.18.0.0/24")!))]),
        ("domain", .init(server: .domain("leak.example")), [.init(server: .host("leak.example"))]),
    ]

    @Test(arguments: partly.map(\.0)) func anAllowThatIsDeniedInPartComesFirst(_ how: String) async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        let (_, allowed, denied) = try #require(Self.partly.first { $0.0 == how })
        let allow = try #require(m.addRule(Rule(action: .allow, condition: allowed, groupID: group.id, isPriority: true)))
        for condition in denied { m.addRule(Rule(action: .deny, condition: condition, groupID: group.id, isPriority: true)) }
        let state = m.localModelSwitch(of: row)
        #expect(!state.isHeld && state.decision.reason == .stillAllowed && state.opening?.id == allow.id)
        #expect(state.shortText == "Partly blocked")
        #expect(try await isLimited(m) == false)
    }

    @Test(arguments: ["interface", "while", "kill switch", "schedule", "section", "profile", "country", "started by", "ask", "any program"])
    func aRuleThatWaitsForSomethingComesFirst(_ how: String) async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        var rule = Rule(action: .allow, condition: RuleCondition(app: .app(Self.ollama.ref()), server: .host("leak.example")), groupID: group.id, isPriority: true)
        let never = Schedule(name: "Another day", weekdays: [(Calendar.current.component(.weekday, from: Date()) + 2) % 7 + 1])
        switch how {
        case "interface": rule.condition.interface = .kind(.vpn)
        case "while": rule.condition.whileInterface = .active(.vpn)
        case "kill switch": m.updateSettings { $0.vpnKillSwitch = true }
        case "schedule": m.put(schedules: [never]); rule.scheduleID = never.id
        case "section": m.put(schedules: [never])
        case "profile":
            let other = m.addGroup(name: "Other")
            rule.groupID = other.id
            let travel = m.addProfile(name: "Travel")
            m.editProfile(travel.id) { $0.enabledGroupIDs = [other.id] }
            m.editProfile(try #require(m.activeProfileID)) { $0.enabledGroupIDs.remove(other.id) }
        case "country": rule.condition.geo = .countries(["DE"])
        case "started by": rule.condition.via = T.browser.ref()
        case "ask": rule.action = .ask
        default: rule.condition.app = .any
        }
        let added = try #require(m.addRule(rule))
        if how == "section" {
            let section = m.addSeparator(name: "Mine", color: .blue).id
            m.assign([added.id], toSeparator: section)
            m.setSchedule(never.id, ofSeparator: section)
        }
        let state = m.localModelSwitch(of: row)
        #expect(state.decision.reason == .stillAllowed && state.opening?.id == added.id)
    }

    @Test func aManagedRuleComesFirst() async throws {
        let m = Self.model(), row = try await found(m)
        m.setLocalModelLimited(true, row)
        let managed = ManagedSettings(rules: [.init(action: .allow, server: .domain("leak.example"))])
        _ = m.managedState.take(.valid(managed, payload: Data()), at: Date())
        let state = m.localModelSwitch(of: row)
        #expect(state.decision.reason == .stillAllowed && state.opening?.isManaged == true)
        #expect(state.stillAllowed.contains { $0.contains("leak.example") })
    }

    @Test func aToolTheModelMayStartComesFirst() async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        let curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)
        var ref = curl.ref()
        (ref.path, ref.identifyBy) = (curl.path, .path)
        var started = ConnectionRequest(app: curl, host: nil, ip: "198.51.100.9", port: 443)
        started.app.responsible = ResponsibleApp(Self.ollama)
        #expect(m.evaluateIgnoringPause(started)?.action == .deny)
        var rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(ref)), groupID: group.id, isPriority: true)))
        #expect(m.evaluateIgnoringPause(started)?.action == .allow)
        #expect(m.localModelSwitch(of: row).opening?.id == rule.id)
        #expect(!m.localModelSwitch(of: row).isHeld)
        rule.isPriority = false
        m.updateRule(rule)
        #expect(m.localModelSwitch(of: row).isHeld)
    }

    @Test func theRuleComparedWithIsTheOneThatHolds() async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        var changed = try marked(m)
        changed.condition.port = .single(443)
        m.updateRule(changed)
        m.setLocalModelLimited(true, row)
        #expect(m.localModelSwitch(of: row).isHeld && m.localModelSwitch(of: row).rule?.id != changed.id)
        let allow = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(Self.ollama.ref()), server: .any, port: .single(80)), groupID: group.id, isPriority: true)))
        #expect(m.evaluateIgnoringPause(ConnectionRequest(app: Self.ollama, host: nil, ip: AppModel.anywhere, port: 80))?.action == .allow)
        let state = m.localModelSwitch(of: row)
        #expect(!state.isHeld && state.decision.reason == .stillAllowed && state.opening?.id == allow.id)
    }

    @Test func aRuleThatIncludesHelpersOfTheStarterComesFirst() async throws {
        var server = AppIdentity(name: "Python", path: "/opt/example/bin/python3.13", signing: .adHoc)
        server.script = ScriptRef(path: "/opt/example/venv/bin/mlx_lm.server", sha256: nil)
        let terminal = AppIdentity(name: "Terminal", bundleID: "com.apple.Terminal", path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", signing: .apple)
        let m = Self.model(server), group = try #require(m.defaultGroup)
        m.updateSettings { $0.helpersAnyProgram = true }
        var row = try await found(m)
        #expect(row.model.reach == .itself && row.model.script == server.script?.path)
        m.setLocalModelLimited(true, row)
        #expect(m.localModelSwitch(of: row).isHeld)
        var rule = Rule(action: .allow, condition: RuleCondition(app: .app(terminal.ref()), server: .domain("leak.example")), groupID: group.id, isPriority: true)
        rule.coversHelpers = true
        let added = try #require(m.addRule(rule))
        var request = ConnectionRequest(app: server, host: "leak.example", ip: "198.51.100.9", port: 443)
        request.app.responsible = ResponsibleApp(terminal)
        #expect(m.evaluateIgnoringPause(request)?.action == .allow)
        for reach in [LocalModel.Reach.itself, .unsure, .started] {
            row.model.reach = reach
            let state = m.localModelSwitch(of: row)
            #expect(!state.isHeld && state.opening?.id == added.id, "\(reach)")
        }
    }

    @Test(arguments: ["com.apple.curl", "com.example.unknown"]) func aToolNamedByItsIdentifierComesFirst(_ identifier: String) async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        let ref = AppRef(name: identifier, bundleID: identifier, teamID: nil)
        let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(ref)), groupID: group.id, isPriority: true)))
        #expect(m.localModelSwitch(of: row).opening?.id == rule.id)
    }

    @Test(arguments: [ServerMatcher.host("127.0.0.1"), .host("localhost"), .cidr(CIDR("127.0.0.0/8")!), .cidr(CIDR("::1")!)])
    func aRuleForThisMacAloneDoesNotCount(_ server: ServerMatcher) async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: server), groupID: group.id, isPriority: true))
        #expect(m.localModelSwitch(of: row).isHeld)
        var servers = HostGroup(name: "Here", entries: ["127.0.0.1", "::1"])
        m.put(hostGroups: [servers])
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .group(servers.id)), groupID: group.id, isPriority: true))
        #expect(m.localModelSwitch(of: row).isHeld)
        servers.entries.append("leak.example")
        m.put(hostGroups: [servers])
        #expect(!m.localModelSwitch(of: row).isHeld)
    }

    @Test func aPortGroupIsLookedInto() async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        let ports = PortGroup(name: "Web", entries: ["udp:5000-5010"])
        m.put(portGroups: [ports])
        m.setLocalModelLimited(true, row)
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(Self.ollama.ref()), server: .any, port: .group(ports.id)), groupID: group.id, isPriority: true))
        let state = m.localModelSwitch(of: row)
        #expect(state.decision.reason == .stillAllowed && !state.stillAllowed.isEmpty)
    }

    @Test func whatTheModelStartsMayGoFirstToo() async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setLocalModelLimited(true, row)
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple).ref()), server: .any, via: Self.ollama.ref()),
                       groupID: group.id, isPriority: true))
        #expect(m.localModelSwitch(of: row).decision.reason == .stillAllowed)
    }

    @Test func readTopToBottomOnlyRulesAboveCount() async throws {
        let m = Self.model(), row = try await found(m), group = try #require(m.defaultGroup)
        m.setTopToBottom(true)
        m.setLocalModelLimited(true, row)
        let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(Self.ollama.ref()), server: .regex(".*[.]example")), groupID: group.id)))
        let limit = try marked(m)
        m.moveInOrder([rule.id], before: nil, separator: nil)
        #expect(m.localModelSwitch(of: row).isHeld)
        m.moveInOrder([rule.id], before: limit.id, separator: nil)
        #expect(m.localModelSwitch(of: row).decision.reason == .stillAllowed)
    }

    @Test func saysWhenProgramsItStartsAreNotHeld() async throws {
        let m = Self.model()
        m.setLocalModelLimited(true, try await found(m))
        var state = try await state(m)
        #expect(state.isHeld && state.reach == .unsure)
        let texts = [LocalModel.Reach.started, .unsure, .itself].map { reach in
            state.reach = reach
            return state.shortText
        }
        #expect(texts == ["Blocked", "Blocked, not always with programs it starts", "Blocked, without programs it starts"])
        #expect(try await m.controlLocalModels(ControlCall(path: ["ai", "models"])).contains("not-always-covered"))
    }


    @Test func anOpenConnectionStaysOpenWhenAnotherIsRefused() async throws {
        let m = Self.model()
        m.setLocalModelLimited(true, try await found(m))
        let open = T.flow(Self.ollama, host: "open.example", ip: "198.51.100.8", sent: 1, recv: 1)
        m.handle(.opened(open))
        m.handle(.opened(T.flow(Self.ollama, host: "open.example", ip: "198.51.100.8", action: .deny)))
        m.refreshConnections()
        #expect(m.flows[open.id]?.isLive == true)
        #expect(try await state(m).stillOpen == ["ollama: open.example"])
        m.handle(.closed(id: open.id, at: Date()))
        m.refreshConnections()
        #expect(try await state(m).stillOpen.isEmpty)
        m.handle(.opened(T.flow(Self.ollama, host: "open.example", ip: "198.51.100.8", action: .deny)))
        #expect(m.flows[open.id]?.isLive == false)
    }

    @Test func aConnectionARouteClosedWasRefused() async throws {
        let m = Self.model()
        var flow = T.flow(Self.ollama, host: "closed.example", ip: "198.51.100.8")
        (flow.isLive, flow.route) = (false, RouteOutcome(kind: .blocked, target: "VPN"))
        m.handle(.opened(flow))
        m.refreshConnections()
        #expect(try await found(m).total?.blocked == 1)
    }


    private static let proxy = AppIdentity(name: "privoxy", path: "/opt/example/bin/privoxy", signing: .adHoc)
    private static let running: @Sendable (Int32) -> AppIdentity? = {
        let programs: [Int32: AppIdentity] = [1: ollama, 2: proxy, 3: T.browser, 4: ollama]
        return { programs[$0] }
    }()

    private static func service(_ pid: Int32, _ port: UInt16, _ address: String, clients: [Int32]) -> LocalService {
        var service = LocalService(pid: pid, process: "p", port: port, addresses: [address])
        service.clients = clients.map { .init(address: "127.0.0.1", port: UInt16(50_000 + $0), process: nil, pid: $0, fromNetwork: false) }
        return service
    }

    @Test func tellsWhoIsConnectedToAModelAndToWhomItIs() async throws {
        let m = Self.model()
        m.handle(.opened(T.flow(Self.proxy, host: "relay.example", ip: "198.51.100.5", sent: 77, recv: 1)))
        m.refreshConnections()
        m.localServices = [Self.service(2, 8118, "127.0.0.1", clients: [1, 9]), Self.service(1, 11434, "*", clients: [3, 4, 9]), Self.service(1, 9000, "127.0.0.1", clients: [])]
        let row = try #require(await m.localModelReport(.h24, identify: Self.running).rows.first)
        #expect(row.ports == [.init(number: 9000, isOpen: false), .init(number: 11434, isOpen: true)])
        #expect(row.clients.map(\.id) == [T.browser.id] && row.clients[0].total == nil)
        #expect(row.localServers.map(\.id) == [Self.proxy.id] && row.localServers[0].total?.sent == 77)
        #expect(row.model.isListening && row.total?.sent == 4_096)
        m.localServices = []
        #expect(try #require(await m.localModelReport(.h24, identify: Self.running).rows.first).clients.count == 1)
        m.clearHistory()
        #expect(m.modelLinks.isEmpty)
        _ = await m.localModelReport(.h24, identify: Self.running)
        #expect(m.modelLinks.isEmpty)
    }

    @Test func remembersTheLatestProgramsOnly() {
        var links = LocalModelReport.Links()
        for i in 0..<200 {
            links.note(clients: [.init(app: AppIdentity(name: "p", path: "/p/\(i)", signing: .adHoc), lastSeen: Date(timeIntervalSince1970: Double(i)))], servers: [])
        }
        #expect(links.clients.count == LocalModelReport.Links.maximum && links.clients.values.allSatisfy { $0.lastSeen.timeIntervalSince1970 >= 150 } && links.servers.isEmpty)
    }

    @Test func aModelThatIsGoneIsForgotten() async throws {
        let m = Self.model()
        m.modelLinks["/gone"] = .init(clients: [T.browser.id: .init(app: T.browser, lastSeen: Date())])
        _ = await m.localModelReport(.h24)
        #expect(m.modelLinks["/gone"] == nil)
    }


    @Test func undoAndRedoTakeTheSwitchAlong() async throws {
        let m = Self.model(), row = try await found(m)
        m.startRuleHistoryAnew()
        let before = m.rules
        m.setLocalModelLimited(true, row)
        m.undoRuleChange()
        #expect(m.rules.map(\.id) == before.map(\.id))
        #expect(try await !state(m).isOn)
        m.redoRuleChange()
        #expect(try await state(m).isHeld)
        m.setLocalModelLimited(false, try await found(m))
        m.undoRuleChange()
        #expect(try await state(m).isHeld)
    }

    @Test func tidyUpAndMergingLeaveTheRule() async throws {
        let m = Self.model(), row = try await found(m)
        m.setLocalModelLimited(true, row)
        let rule = try marked(m), mine = try #require(m.defaultGroup)
        #expect(!m.ruleSuggestions.contains { $0.ruleID == rule.id && $0.kind == .idlePriority })
        for host in ["a.example", "b.example"] {
            m.addRule(Rule(notes: rule.notes, action: .deny, condition: RuleCondition(app: rule.condition.app, server: .host(host), port: .any, transport: .any, direction: .outgoing), groupID: mine.id))
        }
        #expect(!m.mergeableRules().contains { $0.keeper == rule.id || $0.others.contains(rule.id) })
        m.mergeRules()
        #expect(m.rule(id: rule.id) == rule)
        #expect(try await state(m).isHeld)
        var weaker = rule
        weaker.isPriority = false
        m.updateRule(weaker)
        #expect(!m.mergeableRules().contains { $0.keeper == rule.id || $0.others.contains(rule.id) })
    }

    @Test func anArchiveBringsTheRuleToAnotherMac() async throws {
        let m = Self.model(), other = Self.model()
        m.setLocalModelLimited(true, try await found(m))
        try other.importRules(from: m.exportRulesJSON(), mode: .merge)
        let row = try await found(other)
        #expect(other.localModelSwitch(of: row).isHeld)
        other.setLocalModelLimited(false, row)
        #expect(try await !state(other).isOn)
    }

    @Test func aSharedFolderBringsTheRuleToAnotherMac() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sync-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let m = Self.model(), other = Self.model()
        m.addSyncFolder(folder); other.addSyncFolder(folder)
        m.setLocalModelLimited(true, try await found(m))
        await m.writeRuleSyncFiles()
        other.applySyncOffer(try #require(await other.syncOffers().first))
        #expect(try await state(other).isHeld)
        #expect(try await state(other).rule?.id == marked(m).id)
    }

    @Test func aBackupBringsTheRuleBack() async throws {
        let m = Self.model()
        m.setLocalModelLimited(true, try await found(m))
        let backup = try SettingsBackup.decode(await m.backupData())
        m.setLocalModelLimited(false, try await found(m))
        #expect(try await !state(m).isOn)
        try await m.restoreBackup(backup, takingEverything: true)
        let next = AppModel(store: m.store, evaluator: CachedRuleEvaluator())
        await next.load()
        next.status = .active
        let row = try await found(next)
        #expect(next.localModelSwitch(of: row).isHeld)
        next.setLocalModelLimited(false, row)
        #expect(!next.rules.contains { $0.mark == .limitedModel })
    }

    @Test func aRowFromBeforeDoesNoHarm() async throws {
        let m = Self.model(), old = try await found(m)
        m.setLocalModelLimited(true, old)
        m.setLocalModelLimited(true, old)
        #expect(m.rules.count { $0.mark == .limitedModel } == 1 && m.localModelSwitch(of: old).isOn)
        m.setLocalModelLimited(false, old)
        m.setLocalModelLimited(false, old)
        #expect(!m.rules.contains { $0.mark == .limitedModel })
    }
}
