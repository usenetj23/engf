import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Rule folding in the model") struct RuleFoldingModelTests {
    private let app = AppIdentity(name: "tool", bundleID: nil, path: "/opt/example/tool", signing: CodeSigning(kind: .unsigned))

    private func alert(_ host: String, ip: String = "203.0.113.7") -> PendingAlert {
        PendingAlert(app: app, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp))
    }

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.groups = [RuleGroup(name: "My Rules")]
        return m
    }

    @Test(arguments: [false, true]) func answersForOneProgramShareARule(topToBottom: Bool) async throws {
        let m = try model()
        m.isLoaded = true
        if topToBottom { m.setTopToBottom(true) }
        #expect(m.isTopToBottom == topToBottom)
        let first = try #require(await m.resolveAlert(alert("api.one.com"), decision: .quick(.allow)))
        let second = await m.resolveAlert(alert("api.two.com"), decision: .quick(.allow))
        #expect(second?.id != first.id && m.rules.map(\.id) == [second?.id], "a rule with a list is a new one")
        #expect(m.evaluationOrder.map { !$0.contains(first.id) } ?? true)
        #expect(m.hostGroups.map(\.entries) == [["*.one.com", "*.two.com"]])
        for host in ["api.one.com", "api.two.com"] { #expect(m.evaluate(alert(host).request)?.matchedRuleID == second?.id) }
        #expect(m.evaluate(alert("api.three.com").request)?.matchedRuleID == nil)
        await m.resolveAlert(alert("api.three.com"), decision: .quick(.deny))
        #expect(m.rules.count == 2, "a Deny is a rule of its own")
    }

    @Test func withdrawingAllowSimilarTakesOnlyItsServer() async throws {
        let m = try model()
        await m.resolveAlert(alert("api.one.com"), decision: .quick(.allow))
        await m.allowSimilar(alert("api.two.com"), basedOn: .quick(.allow))
        m.withdrawSimilarAnswer()
        #expect(m.rules.count == 1 && m.hostGroups.first?.entries == ["*.one.com"])
    }

    @Test func aListGoesWithItsRule() async throws {
        let m = try model()
        await m.resolveAlert(alert("api.one.com"), decision: .quick(.allow))
        await m.resolveAlert(alert("api.two.com"), decision: .quick(.allow))
        m.deleteRule(try #require(m.rules.first?.id))
        #expect(m.rules.isEmpty && m.hostGroups.isEmpty)
    }

    @Test func aBonjourReplyStartsFromTheLocalNetwork() {
        var reply = PendingAlert(app: app, endpoint: Endpoint(host: nil, ip: "192.168.50.4", port: 5353, transport: .udp), direction: .incoming)
        let scopes = AlertChoices.serverScopes(for: reply)
        #expect(AlertChoices.initialServerScope(for: reply, among: scopes, preferred: .domain) == .localNetwork)
        reply.direction = .outgoing
        #expect(AlertChoices.initialServerScope(for: reply, among: scopes, preferred: .domain) == .host)
    }

    private func rule(_ m: AppModel, _ action: RuleAction, _ server: ServerMatcher, transport: TransportMatcher = .any) throws -> Rule {
        let group = try #require(m.groups.first)
        return try #require(m.addRule(Rule(action: action, condition: RuleCondition(app: .app(app.ref()), server: server, port: .single(443), transport: transport,
                                                                                    direction: .outgoing), groupID: group.id)))
    }

    private func connection(_ host: String) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: host, ip: "203.0.113.7", port: 443, transport: .tcp), verdict: Verdict(action: .deny, source: .oneTimeDecision, reason: ""))
    }

    private func twoMacs() throws -> (folder: URL, first: AppModel, second: AppModel) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-fold-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        func mac() throws -> AppModel {
            let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
            m.bootstrapDefaults()
            m.isLoaded = true
            m.addSyncFolder(folder)
            return m
        }
        return (folder, try mac(), try mac())
    }

    private func offers(from a: AppModel, to b: AppModel) async -> [SyncOffer] { await a.writeRuleSyncFiles(); return await b.syncOffers() }
    private func accept(from a: AppModel, to b: AppModel) async {
        for offer in await offers(from: a, to: b) { b.applySyncOffer(offer, sections: offer.defaultSections) }
    }
    private func denied(_ m: AppModel, _ host: String) -> Bool { m.evaluate(alert(host).request)?.action == .deny }

    @Test(arguments: ["delete", "off", "allow", "notes"]) func aChangeOfOneRuleElsewhereNeverTakesTheList(_ change: String) async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        let hosts = ["a.example", "b.example", "c.example"]
        for host in hosts { _ = try rule(first, .deny, .host(host)) }
        await accept(from: first, to: second)
        #expect(second.mergeRules() == 2)
        let theirs = try #require(first.rules.first)
        try await Task.sleep(for: .milliseconds(1100))
        switch change {
        case "delete": first.deleteRule(theirs.id)
        case "off": first.toggleRule(theirs.id)
        case "allow": var r = theirs; r.action = .allow; first.updateRule(r)
        default: var r = theirs; r.notes = "x"; first.updateRule(r)
        }
        await accept(from: first, to: second)
        for host in hosts { #expect(denied(second, host), "\(change) \(host)") }
    }

    @Test(arguments: [false, true], ["a.example", "b.example"]) func aDenyElsewhereReachesAListOfAllowed(topToBottom: Bool, host: String) async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        for host in ["a.example", "b.example", "c.example"] { _ = first.setDecision(.allow, for: connection(host)) }
        await accept(from: first, to: second)
        if topToBottom { second.setTopToBottom(true) }
        #expect(second.mergeRules() == 2)
        try await Task.sleep(for: .milliseconds(1100))
        _ = first.setDecision(.deny, for: connection(host))
        await accept(from: first, to: second)
        #expect(denied(second, host) && !denied(second, "c.example"))
        #expect(await offers(from: first, to: second).isEmpty)
        await accept(from: second, to: first)
        #expect(denied(first, host) && !denied(first, "c.example"))
        #expect(await offers(from: second, to: first).isEmpty)
        second.deleteRules(second.rules.filter { $0.action == .deny }.map(\.id))
        #expect(await offers(from: first, to: second).flatMap(\.added).isEmpty)
    }

    @Test(arguments: [false, true]) func aListOfAllowedNeverReplacesADeny(blockerFirst: Bool) async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        for host in ["a.example", "b.example", "c.example"] { _ = first.setDecision(.allow, for: connection(host)) }
        await accept(from: first, to: second)
        _ = first.setDecision(.deny, for: connection("a.example"))
        try await Task.sleep(for: .milliseconds(1100))
        #expect(second.mergeRules() == 2)
        let ways = [(second, first), (first, second)]
        for (from, to) in (blockerFirst ? ways : ways.reversed()) + ways { await accept(from: from, to: to) }
        for m in [first, second] { #expect(denied(m, "a.example") && !denied(m, "b.example")) }
        #expect(!second.rules.contains { rule in rule.condition.server == .group(rule.id) && first.rules.contains { $0.id == rule.id && $0.action != rule.action } })
        for (from, to) in ways { #expect(await offers(from: from, to: to).isEmpty) }
    }

    @Test func listsThatDisagreeStandSideBySide() async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        for host in ["a.example", "b.example"] { _ = first.setDecision(.allow, for: connection(host)) }
        #expect(first.mergeRules() == 1)
        await accept(from: first, to: second)
        var deny = try #require(first.rules.first { $0.condition.server == .group($0.id) })
        deny.action = .deny
        first.updateRule(deny)
        var list = try #require(first.hostGroups.first { $0.id == deny.id })
        list.entries.append("x.example")
        first.updateHostGroup(list)
        try await Task.sleep(for: .milliseconds(1100))
        var allow = try #require(second.rule(id: deny.id))
        allow.notes = "newer"
        second.updateRule(allow)
        let ways = [(second, first), (first, second)]
        for (from, to) in ways + ways { await accept(from: from, to: to) }
        for m in [first, second] { for host in ["a.example", "b.example", "x.example"] { #expect(denied(m, host), "\(host)") } }
        for (from, to) in ways { #expect(await offers(from: from, to: to).isEmpty) }
        list.entries.append("y.example")
        first.updateHostGroup(list)
        await accept(from: first, to: second)
        #expect(denied(second, "y.example"))
    }

    @Test func aDeletedListOfAllowedDoesNotComeBackInPieces() async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        for host in ["a.example", "b.example", "c.example"] { _ = first.setDecision(.allow, for: connection(host)) }
        await accept(from: first, to: second)
        #expect(second.mergeRules() == 2)
        second.deleteRules(second.rules.map(\.id))
        #expect(await offers(from: first, to: second).flatMap(\.added).isEmpty)
    }

    @Test func aServerAllowedHereDoesNotComeBackAsDenied() async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        for host in ["a.example", "b.example", "c.example"] { _ = first.setDecision(.deny, for: connection(host)) }
        #expect(first.mergeRules() == 2)
        await accept(from: first, to: second)
        #expect(denied(second, "b.example"))
        _ = first.setDecision(.allow, for: connection("b.example"))
        await accept(from: second, to: first)
        #expect(!denied(first, "b.example") && denied(first, "a.example"))
    }

    @Test func aCopyHasAListOfItsOwn() throws {
        let m = try model()
        m.isLoaded = true
        for host in ["a.example", "b.example"] { _ = m.setDecision(.deny, for: connection(host)) }
        m.mergeRules()
        let listed = try #require(m.rules.first), copy = try #require(m.duplicateRule(listed.id))
        #expect(copy.condition.server == .group(copy.id) && m.hostGroups.count == 2)
        var shared = Rule(action: .deny, condition: listed.condition, groupID: listed.groupID)
        shared.condition.port = .any
        let user = try #require(m.addRule(shared))
        #expect(m.removeServer("b.example", fromListOf: listed.id) == .removed)
        let list = { (rule: Rule) in m.hostGroups.first { m.rule(id: rule.id)?.condition.server == .group($0.id) }?.entries }
        #expect(list(listed) == ["a.example"] && list(copy) == ["a.example", "b.example"] && list(user) == ["a.example", "b.example"])
    }

    @Test func decidingAboutAServerOfAListIsOneStepOfUndo() throws {
        let m = try model()
        m.isLoaded = true
        for host in ["a.example", "b.example"] { _ = m.setDecision(.deny, for: connection(host)) }
        m.mergeRules()
        _ = m.setDecision(.allow, for: connection("b.example"))
        #expect(!denied(m, "b.example"))
        m.undoRuleChange()
        #expect(denied(m, "b.example") && m.rules.count == 1)
    }

    @Test func aMergeNeverDeletesRulesOnAnotherMac() async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        for host in ["a.example", "b.example", "c.example"] { _ = try rule(first, .deny, .host(host)) }
        for offer in await offers(from: first, to: second) { second.applySyncOffer(offer, sections: offer.defaultSections) }
        #expect(second.rules.count == 3)

        #expect(first.mergeRules() == 2)
        let file = try #require(try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first)
        for offer in await offers(from: first, to: second) {
            #expect(offer.deletions.isEmpty)
            second.applySyncOffer(offer, sections: offer.defaultSections)
        }
        #expect((try RulesArchive.decode(Data(contentsOf: file)).deletedRules ?? []).isEmpty)
        for host in ["a.example", "b.example", "c.example"] { #expect(denied(second, host), "\(host)") }
        #expect(await offers(from: second, to: first).isEmpty, "the merged rules do not come back")

        await second.resolveAlert(alert("d.example"), decision: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .forever))
        await first.resolveAlert(alert("e.example"), decision: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .forever))
        for (from, to) in [(first, second), (second, first)] {
            for offer in await offers(from: from, to: to) { to.applySyncOffer(offer, sections: offer.defaultSections) }
        }
        for m in [first, second] { for host in ["a.example", "d.example", "e.example"] { #expect(denied(m, host), "\(host)") } }
        #expect(await offers(from: first, to: second).isEmpty)
        #expect(await offers(from: second, to: first).isEmpty)
    }

    @Test func aListStaysWhereItsFirstRuleStood() throws {
        let m = try model()
        m.isLoaded = true
        m.setTopToBottom(true)
        let one = try rule(m, .deny, .host("a.example"))
        _ = try rule(m, .deny, .host("b.example"))
        let last = try rule(m, .allow, .any)
        let separator = m.addSeparator(name: "Mine", color: .blue)
        m.assign([one.id], toSeparator: separator.id)
        m.assign(m.rules.filter { $0.condition.server == .host("b.example") }.map(\.id), toSeparator: separator.id)
        m.selectedRuleID = one.id
        #expect(m.mergeRules() == 1)
        let listed = try #require(m.rules.first { $0.condition.server == .group($0.id) })
        let order = try #require(m.evaluationOrder)
        #expect(m.section(listed.id) == separator.id && m.selectedRuleID == listed.id)
        #expect(try #require(order.firstIndex(of: listed.id)) < (try #require(order.firstIndex(of: last.id))))
        m.undoRuleChange()
        #expect(m.section(one.id) == separator.id && m.rules.count == 3)
    }

    @Test func aListInAGroupKeptAtTheBottomKeepsItsPlace() throws {
        let m = try model()
        m.isLoaded = true
        m.groups[0].keepsAtBottom = true
        m.setTopToBottom(true)
        for host in ["a.example", "b.example"] { _ = try rule(m, .deny, .host(host)) }
        let last = try rule(m, .allow, .domain("example"))
        #expect(m.mergeRules() == 1)
        #expect(m.evaluationOrder?.count == 2 && m.evaluationOrder?.last == last.id && denied(m, "b.example"))
    }

    private func blocksAboveAllow(topToBottom: Bool) throws -> (AppModel, one: Rule, allow: Rule) {
        let m = try model()
        m.isLoaded = true
        m.observeRuleChange()
        if topToBottom { m.setTopToBottom(true) }
        let one = try rule(m, .deny, .host("evil.example"))
        _ = try rule(m, .deny, .host("bad.example"))
        return (m, one, try rule(m, .allow, .any))
    }

    @Test func undoingAMoveAfterAMergeKeepsTheListInItsPlace() throws {
        let (m, _, _) = try blocksAboveAllow(topToBottom: true)
        let last = try rule(m, .deny, .host("x.org"), transport: .udp)
        m.moveInOrder([last.id], before: m.evaluationOrder?.first, separator: nil)
        #expect(m.mergeRules() == 1 && m.canUndoOrderChange)
        m.undoOrderChange()
        #expect(denied(m, "evil.example") && denied(m, "bad.example"))
        m.undoRuleChange()
        #expect(denied(m, "evil.example") && denied(m, "bad.example"))
        m.undoRuleChange()
        #expect(m.rules.count == 4, "\(m.rules.map(\.condition.server))")
        #expect(denied(m, "evil.example") && denied(m, "bad.example"))
    }

    @Test(arguments: [false, true]) func theOrderKeptForLaterHoldsAfterAMergeIsTakenBack(mergedTopToBottom: Bool) throws {
        let (m, _, _) = try blocksAboveAllow(topToBottom: true)
        if !mergedTopToBottom { m.setTopToBottom(false) }
        #expect(m.mergeRules() == 1)
        if mergedTopToBottom { m.setTopToBottom(false) }
        m.setTopToBottom(true)
        #expect(denied(m, "evil.example") && denied(m, "bad.example"))
        m.setTopToBottom(false)
        m.undoRuleChange()
        #expect(m.rules.count == 3)
        m.setTopToBottom(true)
        #expect(denied(m, "evil.example") && denied(m, "bad.example"))
    }

    @Test func aListMadeWhilePrecedenceDecidesGetsAPlaceInTheKeptOrder() throws {
        let m = try model()
        m.isLoaded = true
        m.setTopToBottom(true)
        let group = try #require(m.groups.first)
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .domain("x.example"), port: .any, direction: .outgoing), groupID: group.id))
        m.setTopToBottom(false)
        for host in ["evil.x.example", "bad.example"] { _ = try rule(m, .deny, .host(host)) }
        #expect(m.mergeRules() == 1)
        m.setTopToBottom(true)
        #expect(denied(m, "evil.x.example") && denied(m, "bad.example"))
    }

    @Test func aListOfBlockedServersStandsAboveAnAllowHere() async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        _ = first.setDecision(.allow, for: connection("a.example"))
        await accept(from: first, to: second)
        second.setTopToBottom(true)
        for host in ["a.example", "b.example"] { _ = first.setDecision(.deny, for: connection(host)) }
        #expect(first.mergeRules() == 1)
        await accept(from: first, to: second)
        #expect(denied(second, "a.example") && denied(second, "b.example"))
        _ = second.setDecision(.allow, for: connection("c.example"))
        _ = first.setDecision(.deny, for: connection("d.example"))
        #expect(first.mergeRules() == 1)
        await accept(from: first, to: second)
        #expect(denied(second, "d.example") && !denied(second, "c.example"))
    }

    @Test(arguments: [false, true]) func aListNeverMovesIntoTheSectionOfAnAllow(isOff: Bool) async throws {
        let (folder, first, second) = try twoMacs()
        defer { try? FileManager.default.removeItem(at: folder) }
        for host in ["evil.x.example", "bad.example"] { _ = first.setDecision(.deny, for: connection(host)) }
        #expect(first.mergeRules() == 1)
        await accept(from: first, to: second)
        let listed = try #require(second.rules.first { $0.condition.server == .group($0.id) })
        var condition = listed.condition
        condition.server = .domain("x.example")
        let allow = try #require(second.addRule(Rule(action: .allow, condition: condition, groupID: listed.groupID)))
        second.setTopToBottom(true)
        let section = second.addSeparator(name: "Working hours", color: .blue)
        second.assign([allow.id], toSeparator: section.id)
        second.moveInOrder([allow.id], before: listed.id, separator: section.id)
        if isOff { second.setSeparator(section.id, active: false) }
        _ = first.setDecision(.deny, for: connection("new.example"))
        #expect(first.mergeRules() == 1)
        #expect(second.section(listed.id) == nil)
        await accept(from: first, to: second)
        #expect(second.section(listed.id) == nil && second.section(allow.id) == section.id)
        for host in ["evil.x.example", "bad.example", "new.example"] { #expect(denied(second, host), "\(host)") }
    }

    @Test func redoWhilePrecedenceDecidesKeepsThePlaceOfTheList() throws {
        let m = try model()
        m.isLoaded = true
        m.observeRuleChange()
        m.setTopToBottom(true)
        let group = try #require(m.groups.first)
        func add(_ action: RuleAction, _ server: ServerMatcher, _ port: PortMatcher) {
            _ = m.addRule(Rule(action: action, condition: RuleCondition(app: .app(app.ref()), server: server, port: port, direction: .outgoing), groupID: group.id))
        }
        add(.deny, .host("evil.example"), .any); add(.deny, .host("bad.example"), .any); add(.allow, .any, .single(443))
        #expect(m.mergeRules() == 1)
        m.setTopToBottom(false)
        m.undoRuleChange()
        m.redoRuleChange()
        #expect(m.rules.count == 2)
        m.setTopToBottom(true)
        #expect(denied(m, "evil.example") && denied(m, "bad.example"))
    }

    @Test func allowSimilarCanBeWithdrawnAfterItsRuleBecameAList() async throws {
        let m = try model()
        m.isLoaded = true
        await m.allowSimilar(alert("api.one.com"), basedOn: .quick(.allow))
        await m.resolveAlert(alert("api.two.com"), decision: .quick(.allow))
        m.withdrawSimilarAnswer()
        #expect(m.rules.count == 1 && m.hostGroups.first?.entries == ["*.two.com"])
    }

    @Test func undoAndRedoOfAMergeTellOtherMacsNothing() throws {
        let m = try model()
        m.isLoaded = true
        for host in ["a.example", "b.example"] { _ = try rule(m, .deny, .host(host)) }
        m.observeRuleChange()
        #expect(m.mergeRules() == 1)
        m.observeRuleChange()
        m.undoRuleChange()
        #expect(m.rules.count == 2)
        m.redoRuleChange()
        #expect(m.rules.count == 1 && m.syncTombstones.allSatisfy { $0.isMerged == true })
    }

    @Test func allowingAServerOfAMergedDenyWorks() throws {
        let m = try model()
        m.isLoaded = true
        for host in ["a.example", "b.example"] { _ = m.setDecision(.deny, for: connection(host)) }
        #expect(m.mergeRules() == 1)
        #expect(m.setDecision(.allow, for: connection("b.example"))?.action == .allow)
        #expect(m.evaluate(alert("b.example").request)?.action == .allow && m.evaluate(alert("a.example").request)?.action == .deny)
        _ = m.setDecision(.allow, for: connection("a.example"))
        #expect(m.evaluate(alert("a.example").request)?.action == .allow)
    }

    @Test func switchingToTopToBottomAfterAMergeOpensNothing() throws {
        let m = try model()
        m.isLoaded = true
        for host in ["evil.x.example", "bad.y.example"] { _ = try rule(m, .deny, .host(host)) }
        _ = try rule(m, .allow, .domain("x.example"))
        #expect(m.mergeRules() == 1)
        m.setTopToBottom(true)
        #expect(m.evaluate(alert("evil.x.example").request)?.action == .deny && m.evaluate(alert("www.x.example").request)?.action == .allow)
    }

    @Test func aFailedWriteIsMadeAgainWhole() async throws {
        let store = try Store(location: .memory), m = AppModel(store: store, evaluator: CachedRuleEvaluator())
        m.groups = [RuleGroup(name: "My Rules")]
        m.isLoaded = true
        for host in ["a.example", "b.example"] { _ = try rule(m, .deny, .host(host)) }
        let gone = m.rules[1].id
        m.mergeRules()
        m.unsavedFold = (Set(m.rules.map(\.id)), [gone])
        await m.flushPersistence()
        let saved = try await store.loadSnapshot(connectionsSince: .distantPast).rules
        let lists = try JSONDecoder().decode([HostGroup].self, from: Data(try #require(try await store.setting(StoreKey.hostGroups)).utf8))
        #expect(saved.count == 1 && lists.map(\.id) == saved.map(\.id) && m.unsavedFold.changed.isEmpty)
    }

    @Test func mergingARealSetDecidesTheSame() async throws {
        let env = ProcessInfo.processInfo.environment
        guard env["ENGF_FOLD_CHECK"] != nil, let db = env["ENGF_SNAPSHOT_DB"] else { return }
        let m = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await m.load()
        let requests = Array(Set(m.connections.map { ConnectionRequest(app: $0.app, endpoint: $0.endpoint, direction: $0.direction, interface: $0.interface) }))
        try #require(!requests.isEmpty)
        let rules = m.rules, order = m.evaluationOrder, count = rules.count
        let start = Date(), folds = m.mergeableRules()
        print("FOLD plan \(Date().timeIntervalSince(start)) s, folds \(folds.count), profiles \(m.profiles.count), requests \(requests.count)")
        func decisions() -> [[RuleAction]] {
            m.profiles.map { profile in
                var c = m.rulesAsWritten
                c.profile = profile
                let engine = RuleEngine(c)
                return requests.map { engine.evaluate($0).action }
            }
        }
        let before = decisions()
        let gone = try #require(m.mergeRules())
        let after = decisions()
        let differing = zip(before, after).map { zip($0, $1).count { $0 != $1 } }
        print("FOLD rules \(count) -> \(m.rules.count), gone \(gone), lists \(m.hostGroups.count), differing \(differing)")
        for (name, n) in Dictionary(grouping: m.rules, by: { $0.appRef?.name ?? "any" }).mapValues(\.count).sorted(by: { $0.value > $1.value }).prefix(15) { print("FOLD left \(n) \(name)") }
        #expect(differing.allSatisfy { $0 == 0 })
        let place = Dictionary((order ?? []).enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: { first, _ in first })
        struct Meaning: Hashable { var entries: Set<String>, action: RuleAction, condition: RuleCondition, group: UUID, notes: String }
        func meaning(_ rule: Rule, _ entries: [String]) -> Meaning {
            var condition = rule.condition
            condition.server = .any
            return Meaning(entries: Set(entries), action: rule.action, condition: condition, group: rule.groupID, notes: rule.notes)
        }
        let old = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let stood = Dictionary(grouping: folds) { meaning(old[$0.keeper]!, $0.entries) }.mapValues { $0.compactMap { place[$0.keeper] } }
        let now = (m.evaluationOrder ?? []).compactMap { id -> Int? in
            if let same = place[id] { return same }
            guard let rule = m.rule(id: id), let list = m.hostGroups.first(where: { $0.id == id }) else { return nil }
            let places = stood[meaning(rule, list.entries)] ?? []
            return places.count == 1 ? places[0] : nil
        }
        #expect(now.count > folds.count)
        #expect(now == now.sorted(), "each list stands where its first rule stood")
        let left = m.mergeableRules()
        print("FOLD again \(left.count), rules \(left.reduce(0) { $0 + $1.others.count }), top to bottom \(m.isTopToBottom), saved order \(m.savedOrder != nil)")
        #expect(left.isEmpty)
        m.undoRuleChange()
        #expect(Set(m.rules.map(\.id)) == Set(rules.map(\.id)) && m.evaluationOrder == order, "one Undo takes it back")
        #expect(m.rules.allSatisfy { back in rules.contains { $0.id == back.id && $0.condition == back.condition } })
    }
}
