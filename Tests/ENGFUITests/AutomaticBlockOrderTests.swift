import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Automatic blocks read top to bottom") struct AutomaticBlockOrderTests {
    private let curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)

    private func model() throws -> (AppModel, allow: Rule, blockAll: Rule) {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let group = RuleGroup(name: "My Rules")
        m.groups = [group]
        m.isLoaded = true
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        let allow = Rule(action: .allow, condition: RuleCondition(app: .app(curl.ref()), server: .domain("example.com"), port: .single(443), transport: .tcp),
                         groupID: group.id)
        let blockAll = Rule(name: "BLOCK ALL", action: .deny, condition: RuleCondition(direction: .both), groupID: group.id)
        m.rules = [allow, blockAll]
        m.setTopToBottom(true)
        m.addAutomaticSeparator(.unapproved)
        m.connections = ConnectionList([Connection(app: curl, endpoint: Endpoint(host: "example.com", ip: "192.0.2.7", port: 443, transport: .tcp),
                                                   verdict: Verdict(action: .allow, source: .rule(allow.id), reason: ""))])
        return (m, allow, blockAll)
    }

    private func verdict(_ m: AppModel) -> RuleAction {
        RuleEngine(m.engineConfiguration).evaluate(ConnectionRequest(app: curl, host: "example.com", ip: "192.0.2.7", port: 443, transport: .tcp)).action
    }

    @Test func aBlockFromTheCommandLineStopsAnAllowedConnection() async throws {
        let (m, _, _) = try model()
        #expect(verdict(m) == .allow)
        #expect(await m.handleControl(ControlRequest(command: .block, target: "example.com", ttl: 60)).ok)
        let block = try #require(m.rules.last)
        #expect(block.isUnapproved, "it still waits for review")
        #expect(m.evaluationOrder?.first == block.id)
        #expect(verdict(m) == .deny)
    }

    @Test func aRuleMadeFromAnAlertStaysInUnapprovedAboveTheCatchAll() throws {
        let (m, allow, blockAll) = try model()
        let section = try #require(m.ruleSeparators.first { $0.automatic == .unapproved })
        for action in [RuleAction.allow, .deny] {
            let made = try #require(m.addRule(Rule(action: action, condition: RuleCondition(app: .app(curl.ref()), server: .host("\(action.rawValue).example.net")),
                                                   groupID: allow.groupID, isUnapproved: true)))
            #expect(m.section(made.id) == section.id)
            let order = try #require(m.evaluationOrder)
            let place = try #require(order.firstIndex(of: made.id))
            #expect(try place > #require(order.firstIndex(of: allow.id)) && place < #require(order.firstIndex(of: blockAll.id)))
        }
    }

    @Test func aDenyAddedFromTheCommandLineGoesAboveTheAllowItIsFor() async throws {
        let (m, allow, _) = try model()
        var request = try #require(ControlRequest(arguments: ["rules", "add", "--file", "-"]))
        request.call?.options["file"] = nil
        request.payload = #"{"action":"deny","app":"/usr/bin/curl","host":"example.com","port":443}"#
        let response = await m.handleControl(request)
        #expect(response.ok, "\(response.output)")
        let order = try #require(m.evaluationOrder)
        let deny = try #require(m.rules.last)
        #expect(try #require(order.firstIndex(of: deny.id)) < #require(order.firstIndex(of: allow.id)))
        #expect(verdict(m) == .deny)
    }

    @Test func moveSaysWhenAnAutomaticSectionHoldsTheRule() async throws {
        let (m, _, _) = try model()
        m.addAutomaticSeparator(.temporary)
        try await add(m, #"{"action":"allow","host":"a.example","name":"Lasting"}"#)
        try await add(m, #"[{"action":"deny","host":"a.example","name":"Timed","lifetime":"1h"},{"action":"deny","host":"b.example","name":"Other","lifetime":"1h"}]"#)
        let lasting = try #require(m.rules.first { $0.name == "Lasting" }), timed = try #require(m.rules.first { $0.name == "Timed" })
        let other = try #require(m.rules.first { $0.name == "Other" })
        let order = m.evaluationOrder
        func move(_ rule: Rule, before anchor: Rule) async throws -> ControlResponse {
            await m.handleControl(try #require(ControlRequest(arguments: ["rules", "move", rule.id.uuidString, "--before", anchor.id.uuidString])))
        }
        let refused = try await move(timed, before: lasting)
        #expect(!refused.ok && refused.output.contains("Temporary"), "\(refused.output)")
        #expect(m.evaluationOrder == order)
        let first = try #require(order?.first { $0 == timed.id || $0 == other.id })
        let (upper, lower) = first == timed.id ? (timed, other) : (other, timed)
        let into = try await move(lasting, before: lower)
        #expect(!into.ok && into.output.contains("Temporary"), "\(into.output)")
        #expect(m.evaluationOrder == order)
        #expect(try await move(lasting, before: upper).ok, "above the first rule is above the section")
        let above = try #require(m.evaluationOrder)
        #expect(try #require(above.firstIndex(of: lasting.id)) < #require(above.firstIndex(of: upper.id)))
        #expect(try await move(lower, before: upper).ok)
        let now = try #require(m.evaluationOrder)
        #expect(try #require(now.firstIndex(of: lower.id)) < #require(now.firstIndex(of: upper.id)))
    }

    @Test func moveSaysWhenKeepAtBottomPutsTheRuleBack() async throws {
        let (m, _, _) = try model()
        try await add(m, #"{"action":"allow","host":"a.example","name":"Lasting"}"#)
        let lasting = try #require(m.rules.first { $0.name == "Lasting" })
        let blocked = try await block(m)
        var last = RuleGroup(name: "Last")
        last.keepsAtBottom = true
        m.groups.append(last)
        let i = try #require(m.rules.firstIndex { $0.id == blocked.id })
        m.rules[i].groupID = last.id
        m.rules[i].lifetime = .forever
        let request = try #require(ControlRequest(arguments: ["rules", "move", lasting.id.uuidString, "--before", blocked.id.uuidString]))
        let response = await m.handleControl(request)
        let order = try #require(m.evaluationOrder)
        let isAbove = try #require(order.firstIndex(of: lasting.id)) < #require(order.firstIndex(of: blocked.id))
        #expect(!isAbove, "the case this test is about")
        #expect(response.output.contains("stays below") && !response.output.contains("moved"), "\(response.output)")
    }


    private func block(_ m: AppModel) async throws -> Rule {
        #expect(await m.handleControl(ControlRequest(command: .block, target: "example.com", ttl: 600)).ok)
        return try #require(m.rules.last)
    }

    private func add(_ m: AppModel, _ json: String) async throws {
        var request = try #require(ControlRequest(arguments: ["rules", "add", "--file", "-"]))
        request.call?.options["file"] = nil
        request.payload = json
        let response = await m.handleControl(request)
        #expect(response.ok, "\(response.output)")
    }

    @Test(arguments: [(false, false), (false, true), (true, false), (true, true)])
    func approvingATimedBlockKeepsIt(isLocked: Bool, isTemporaryOff: Bool) async throws {
        let (m, _, _) = try model()
        m.addAutomaticSeparator(.temporary)
        let temporary = try #require(m.ruleSeparators.first { $0.automatic == .temporary }?.id)
        m.moveSeparatorToEnd(temporary, bottom: true)
        m.moveSeparatorBlock(temporary, before: nil)
        if isTemporaryOff { m.setSeparator(temporary, active: false) }
        let made = try await block(m)
        if isLocked {
            m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
            m.lockSettings()
            #expect(m.isSettingsLocked)
        }
        m.approveRule(made.id)
        #expect(m.rule(id: made.id)?.isUnapproved == false)
        #expect(verdict(m) == .deny)
    }

    @Test(arguments: ["section", "section off", "section at bottom", "group at bottom"])
    func theSectionOfTheDefaultGroupDoesNotHoldIt(_ layout: String) async throws {
        let (m, allow, _) = try model()
        if layout == "group at bottom" {
            var group = m.groups[0]
            group.keepsAtBottom = true
            m.groups = [group]
        } else {
            let section = m.addSeparator(name: "Mine", color: .blue)
            m.assignGroups([allow.groupID], toSeparator: section.id)
            if layout == "section at bottom" { m.setSeparator(section.id, keptAtBottom: true) }
            if layout == "section off" { m.setSeparator(section.id, active: false) }
        }
        let made = try await block(m)
        #expect(m.evaluationOrder?.first == made.id && m.section(made.id) == nil)
        #expect(m.enforcedRules.first { $0.id == made.id }?.isEnabled == true)
        #expect(verdict(m) == .deny)
    }

    @Test func undoingAnEarlierMoveKeepsItOnTop() async throws {
        let (m, allow, _) = try model()
        let other = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(curl.ref()), server: .host("x.test")), groupID: allow.groupID)))
        m.moveInOrder([other.id], before: allow.id, separator: nil)
        let made = try await block(m)
        #expect(m.canUndoOrderChange)
        m.undoOrderChange()
        #expect(m.evaluationOrder?.first == made.id && verdict(m) == .deny)
    }

    @Test func oneMadeByPrecedenceGoesFirstAfterSwitching() async throws {
        let (m, _, _) = try model()
        m.setTopToBottom(false)
        _ = try await block(m)
        m.setTopToBottom(true)
        #expect(verdict(m) == .deny)
    }

    @Test func theUserMayStillMoveIt() async throws {
        let (m, allow, _) = try model()
        let made = try await block(m)
        m.moveInOrder([made.id], before: nil, separator: nil)
        m.reconcileOrder()
        let order = try #require(m.evaluationOrder)
        #expect(try #require(order.firstIndex(of: made.id)) > #require(order.firstIndex(of: allow.id)))
    }

    @Test func oneAnEarlierVersionLeftInUnapprovedGoesFirstWhenAskedForAgain() async throws {
        let (m, allow, blockAll) = try model()
        let old = Rule(action: .deny, condition: RuleCondition(app: .any, server: .host("example.com"), port: .any, transport: .any, direction: .outgoing),
                       groupID: allow.groupID, isUnapproved: true)
        m.rules = [allow, blockAll, old]
        #expect(verdict(m) == .allow)
        _ = try await block(m)
        #expect(m.rules.count == 3 && m.evaluationOrder?.first == old.id)
        #expect(verdict(m) == .deny)
    }

    @Test func anImportedDenyWaitsInUnapproved() throws {
        let (m, allow, _) = try model()
        let section = try #require(m.ruleSeparators.first { $0.automatic == .unapproved })
        m.setSeparator(section.id, active: false)
        let imported = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("snitch.test")), groupID: allow.groupID,
                                                   isUnapproved: true)))
        #expect(m.section(imported.id) == section.id)
        #expect(m.enforcedRules.first { $0.id == imported.id }?.isEnabled == false)
    }

    @Test func theMarkIsSavedAndDoesNotTurnAnAllowIntoOne() throws {
        var rule = Rule(action: .deny, condition: RuleCondition(server: .host("a.test")), groupID: UUID())
        rule.isAutomaticBlock = true
        var read = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule))
        #expect(read.goesFirst)
        read.action = .allow
        #expect(!read.goesFirst)
    }


    @Test func anAllowWrittenAboveItsDenyStaysAnException() async throws {
        let (m, _, _) = try model()
        try await add(m, #"[{"action":"allow","app":"/usr/bin/curl","host":"api.test","port":443},{"action":"deny","app":"/usr/bin/curl","host":"api.test","port":443}]"#)
        let order = try #require(m.evaluationOrder)
        let added = m.rules.suffix(2).map(\.id)
        #expect(try #require(order.firstIndex(of: added[0])) < #require(order.firstIndex(of: added[1])))
    }

    @Test func aDenyForOnePortStopsUDPToo() async throws {
        let (m, allow, _) = try model()
        var udp = allow
        udp.condition.transport = .udp
        m.updateRule(udp)
        try await add(m, #"{"action":"deny","app":"/usr/bin/curl","host":"example.com","port":443}"#)
        let request = ConnectionRequest(app: curl, host: "example.com", ip: "192.0.2.7", port: 443, transport: .udp)
        #expect(RuleEngine(m.engineConfiguration).evaluate(request).action == .deny)
    }

    @Test func aDenyByNameGoesAboveAnAllowForTheAddress() async throws {
        let (m, allow, _) = try model()
        var range = allow
        range.condition.server = .cidr(try #require(CIDR("192.0.2.0/24")))
        m.updateRule(range)
        try await add(m, #"{"action":"deny","app":"/usr/bin/curl","host":"example.com","port":443}"#)
        #expect(verdict(m) == .deny)
    }

    @Test func anOlderAllowDoesNotLiftTheDenyOverItsException() async throws {
        let (m, _, _) = try model()
        try await add(m, #"[{"action":"allow","app":"/usr/bin/curl","host":"api.example.com","port":443},{"action":"deny","app":"/usr/bin/curl","host":"example.com","port":443}]"#)
        let request = ConnectionRequest(app: curl, host: "api.example.com", ip: "192.0.2.7", port: 443, transport: .tcp)
        #expect(RuleEngine(m.engineConfiguration).evaluate(request).action == .allow)
    }


    @Test func replacingItFromTheCommandLineKeepsItFirst() async throws {
        let (m, _, _) = try model()
        let made = try await block(m)
        var request = try #require(ControlRequest(arguments: ["rules", "edit", made.id.uuidString, "--file", "-"]))
        request.call?.options["file"] = nil
        request.payload = #"{"action":"deny","host":"example.com","notes":"checked"}"#
        let response = await m.handleControl(request)
        #expect(response.ok, "\(response.output)")
        #expect(m.rule(id: made.id)?.goesFirst == true && verdict(m) == .deny)
    }

    @Test func aMergedAllowDoesNotTakeThePlaceOfTheBlockBelowIt() async throws {
        let (theirs, allow, _) = try model()
        let made = try await block(theirs)
        let wide = try #require(theirs.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(curl.ref())), groupID: allow.groupID)))
        theirs.moveInOrder([wide.id], before: made.id, separator: nil)
        #expect(theirs.evaluationOrder?.first == wide.id)

        let (m, mine, _) = try model()
        let deny = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(curl.ref()), server: .host("bad.test")), groupID: mine.groupID)))
        m.placeOnTop(deny)
        let request = ConnectionRequest(app: curl, host: "bad.test", ip: "192.0.2.8", port: 443, transport: .tcp)
        #expect(RuleEngine(m.engineConfiguration).evaluate(request).action == .deny)
        try m.importRules(from: theirs.exportRulesJSON(), mode: .merge)
        #expect(m.rule(id: wide.id) != nil && m.evaluationOrder?.first == made.id)
        #expect(RuleEngine(m.engineConfiguration).evaluate(request).action == .deny)
    }

    @Test func blockFailsWhenTheUsersOwnDenyStandsBelowAnAllow() async throws {
        let (m, allow, blockAll) = try model()
        let own = Rule(action: .deny, condition: RuleCondition(app: .any, server: .host("example.com"), port: .any, transport: .any, direction: .outgoing),
                       groupID: allow.groupID)
        m.rules = [allow, blockAll, own]
        m.moveInOrder([own.id], before: blockAll.id, separator: nil)
        let response = await m.handleControl(ControlRequest(command: .block, target: "example.com", ttl: 60))
        #expect(!response.ok && response.output.contains(own.id.uuidString))
        #expect(m.rules.count == 3 && verdict(m) == .allow)
    }

    @Test func blockFailsWhenTheUserPutItIntoASectionThatIsOff() async throws {
        let (m, _, _) = try model()
        let made = try await block(m)
        let section = m.addSeparator(name: "Off", color: .blue)
        m.assign([made.id], toSeparator: section.id)
        m.setSeparator(section.id, active: false)
        #expect(await m.handleControl(ControlRequest(command: .block, target: "example.com", ttl: 60)).ok == false)
    }

    @Test func aLongerTimeExtendsABlockAndAShorterOneDoesNot() async throws {
        let (m, _, _) = try model()
        let made = try await block(m)
        for (ttl, expected) in [(86_400, 86_400.0), (60, 86_400.0)] {
            #expect(await m.handleControl(ControlRequest(command: .block, target: "example.com", ttl: ttl)).ok)
            guard case .until(let end) = m.rule(id: made.id)?.lifetime else { Issue.record("not timed"); return }
            #expect(abs(end.timeIntervalSinceNow - expected) < 60)
        }
        #expect(m.rules.count == 3)
    }

    @Test(arguments: [(false, false), (false, true), (true, false), (true, true)])
    func aTimedBlockOfTheUserKeepsWorkingWhenBlockedForGood(byDetection: Bool, isLocked: Bool) throws {
        let (m, _, _) = try model()
        m.addAutomaticSeparator(.temporary)
        let mine = try #require(m.blockHost("example.com", lifetime: .until(Date().addingTimeInterval(3_600))))
        #expect(m.ruleSeparators.first { $0.id == m.section(mine.id) }?.automatic == .temporary)
        #expect(verdict(m) == .deny)
        if isLocked {
            m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
            m.lockSettings()
        }
        let lasting = try #require(m.block(mine.condition.server, lifetime: .forever, unapproved: byDetection))
        #expect(verdict(m) == .deny)
        #expect(lasting.lifetime == .forever && m.section(lasting.id) == nil)
        #expect((lasting.id != mine.id) == byDetection && lasting.isUnapproved == byDetection)
        if byDetection { #expect(m.rule(id: mine.id)?.lifetime == mine.lifetime) }
        #expect(m.block(mine.condition.server, lifetime: .forever, unapproved: byDetection)?.id == lasting.id, "asked again, nothing is added")
    }
}
