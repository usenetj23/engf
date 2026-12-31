import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

private enum Tool {
    static let built = "1111111111111111111111111111111111111111"
    static let rebuilt = "2222222222222222222222222222222222222222"
    static func app(_ hash: String?) -> AppIdentity {
        AppIdentity(name: "node", path: "/opt/homebrew/bin/node", signing: CodeSigning(kind: .adHoc, cdhash: hash))
    }
}

@MainActor
@Suite("Pause, What Was Blocked and pinned programs") struct ProtectionModelTests {
    private func model(_ store: Store? = nil) throws -> AppModel {
        let m = AppModel(store: try store ?? Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func blocked(_ app: AppIdentity, host: String, ip: String, ago: TimeInterval = 30) -> Connection {
        let endpoint = Endpoint(host: host, ip: ip, port: 443, transport: .tcp)
        return Connection(app: app, endpoint: endpoint, state: .blocked, firstSeen: Date().addingTimeInterval(-ago),
                          verdict: Verdict(action: .deny, source: .modeDefault(.silentDeny), reason: "No rule matched: Silent Deny blocks it"))
    }


    @Test func pausingAllowsEverythingUntilResumed() throws {
        let m = try model()
        m.setMode(.silentDeny)
        let request = ConnectionRequest(app: T.slack, host: "wss.chat.example", ip: "203.0.113.1", port: 443)
        #expect(m.evaluate(request)?.action == .deny)
        m.pauseProtection(for: 600)
        #expect(m.pause?.until != nil && m.engineConfiguration.pause == m.pause)
        #expect(m.evaluate(request)?.source == .paused)
        m.resumeProtection()
        #expect(m.pause == nil && m.engineConfiguration.pause == nil && m.evaluate(request)?.action == .deny)
    }

    @Test func aPauseSurvivesARelaunchUntilItEnds() async throws {
        let store = try Store(location: .memory)
        let first = try model(store)
        first.pauseProtection(for: nil)
        await first.flushPersistence()
        let again = AppModel(store: store)
        await again.load()
        #expect(again.pause?.until == nil && again.pause != nil)
        again.resumeProtection()
        await again.flushPersistence()
        let third = AppModel(store: store)
        await third.load()
        #expect(third.pause == nil)
    }


    @Test func allowingAKeptRowAfterAnUpdatePinsTheProgramThatRunsNow() throws {
        let m = try model()
        m.handle(.opened(blocked(Tool.app(Tool.built), host: "github.com", ip: "140.82.121.4")))
        m.handle(.opened(blocked(Tool.app(Tool.rebuilt), host: "github.com", ip: "140.82.121.4")))
        let row = try #require(m.flows.values.first { $0.endpoint.host == "github.com" })
        #expect(row.app.signing.cdhash == Tool.rebuilt)
        let rule = try #require(m.allowBlocked(row))
        guard case .app(let ref) = rule.condition.app else { Issue.record("Not an app rule"); return }
        #expect(ref.pinnedHash == Tool.rebuilt)
    }

    @Test func aRowSharedWithAHelperNamesTheProgramItsSignatureBelongsTo() throws {
        func program(_ path: String, _ hash: String, helper: String?) -> AppIdentity {
            var app = AppIdentity(name: "Drive", bundleID: "com.example.drive", path: path,
                                  signing: CodeSigning(kind: .developerID, teamID: "ABCDE12345", cdhash: hash))
            app.helperName = helper
            app.userID = helper == nil ? 501 : 0
            return app
        }
        let m = try model()
        let main = program("/Applications/Drive.app/Contents/MacOS/Drive", Tool.built, helper: nil)
        let helper = program("/Applications/Drive.app/Contents/PlugIns/Files.appex/Contents/MacOS/Files", Tool.rebuilt, helper: "Files")
        for app in [main, helper, main] {
            m.handle(.opened(blocked(app, host: "example.com", ip: "93.184.216.34")))
            let rows = m.flows.values.filter { $0.endpoint.host == "example.com" }
            let row = try #require(rows.first)
            #expect(rows.count == 1)
            #expect(row.app.path == app.path && row.app.signing.cdhash == app.signing.cdhash && row.app.helperName == app.helperName && row.app.userID == app.userID)
        }
    }

    @Test func aRelaunchKeepsTheProgramsLastRecord() async throws {
        let store = try Store(location: .memory)
        let first = try model(store)
        first.handle(.opened(blocked(Tool.app(Tool.built), host: "example.com", ip: "93.184.216.34")))
        first.handle(.opened(blocked(Tool.app(Tool.rebuilt), host: "example.org", ip: "93.184.216.35")))
        first.flushDirtyState(counters: true)
        await first.flushPersistence()
        let again = AppModel(store: store)
        await again.load()
        let id = Tool.app(Tool.built).id
        #expect(again.flows.count == 2)
        #expect(again.ledger.apps[id]?.signing.cdhash == Tool.rebuilt)
    }

    private func tool(_ hash: String, _ signing: CodeSigning, id: String? = "com.example.tool") -> AppIdentity {
        var s = signing
        s.cdhash = hash
        s.identifier = id
        return AppIdentity(name: "tool", bundleID: nil, path: "/opt/tools/bin/tool", signing: s)
    }

    private func allowRule(for app: AppIdentity, in m: AppModel) throws -> Rule {
        var ref = app.ref(by: .path)
        ref.pinnedHash = app.signing.cdhash
        let group = try #require(m.groups.first?.id)
        return try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(ref), server: .domain("example.com")),
                                           groupID: group)))
    }

    private func pin(of id: UUID, in m: AppModel) -> String? {
        guard case .app(let ref) = m.rule(id: id)?.condition.app else { return nil }
        return ref.pinnedHash
    }

    private func connect(_ app: AppIdentity, to m: AppModel) {
        m.handle(.opened(blocked(app, host: "example.com", ip: "192.0.2.10")))
    }

    @Test func anUpdateOfTheSameProgramBySameDeveloperMovesTheRules() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.rebuilt] }
        let rule = try allowRule(for: tool(Tool.built, .developer("Example Inc", team: "TEAM123")), in: m)
        connect(tool(Tool.rebuilt, .developer("Example Inc", team: "TEAM123")), to: m)
        #expect(pin(of: rule.id, in: m) == Tool.rebuilt)
    }

    @Test func aRuleMadeBeforeTheSigningIdentifierWasKeptWaitsForTheUser() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.rebuilt] }
        let made = try allowRule(for: tool(Tool.built, .developer("Example Inc", team: "TEAM123")), in: m)
        var old = made
        if case .app(var ref) = old.condition.app { ref.signingIdentifier = nil; old.condition.app = .app(ref) }
        m.updateRules([old])
        connect(tool(Tool.rebuilt, .developer("Example Inc", team: "TEAM123")), to: m)
        #expect(pin(of: made.id, in: m) == Tool.built)
    }

    @Test func anotherProgramOfTheSameDeveloperDoesNotTakeTheRules() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.rebuilt] }
        let rule = try allowRule(for: tool(Tool.built, .developer("Example Inc", team: "TEAM123")), in: m)
        connect(tool(Tool.rebuilt, .developer("Example Inc", team: "TEAM123"), id: "com.example.remote"), to: m)
        #expect(pin(of: rule.id, in: m) == Tool.built)
    }

    @Test func aFileOnDiskThatIsNotTheRunningCodeIsNotTrusted() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.built] }
        let rule = try allowRule(for: tool(Tool.built, .developer("Example Inc", team: "TEAM123")), in: m)
        connect(tool(Tool.rebuilt, .developer("Example Inc", team: "TEAM123")), to: m)
        #expect(pin(of: rule.id, in: m) == Tool.built)
    }

    @Test func applesSignatureDoesNotTakeOverAnAdHocToolsRules() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.rebuilt] }
        let rule = try allowRule(for: tool(Tool.built, .adHoc), in: m)
        connect(tool(Tool.rebuilt, CodeSigning(kind: .appleSystem, identifier: "com.apple.curl"), id: "com.apple.curl"), to: m)
        #expect(pin(of: rule.id, in: m) == Tool.built)
    }

    @Test func anotherSignerLeavesTheRulesAndTheLogSaysWhyUntilTheyAreUpdated() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.rebuilt] }
        let rule = try allowRule(for: tool(Tool.built, .adHoc), in: m)
        connect(tool(Tool.rebuilt, .developer("Someone Else", team: "OTHER99")), to: m)
        #expect(pin(of: rule.id, in: m) == Tool.built)
        let row = try #require(m.flows.values.first { $0.endpoint.host == "example.com" })
        #expect(row.verdict.reason.contains(AppModel.changedProgramReason))
        m.deleteRules([rule.id])
        connect(tool(Tool.rebuilt, .developer("Someone Else", team: "OTHER99")), to: m)
        let after = try #require(m.flows.values.first { $0.endpoint.host == "example.com" })
        #expect(!after.verdict.reason.contains(AppModel.changedProgramReason))
    }

    @Test func aRuleRestoredLaterIsCheckedAtTheNextConnection() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.rebuilt] }
        let current = tool(Tool.rebuilt, .developer("Example Inc", team: "TEAM123"))
        connect(current, to: m)
        let rule = try allowRule(for: tool(Tool.built, .developer("Example Inc", team: "TEAM123")), in: m)
        connect(current, to: m)
        #expect(pin(of: rule.id, in: m) == Tool.rebuilt)
    }

    @Test func aHiddenProgramsRulesFollowItsUpdateToo() throws {
        let m = try model()
        m.programCodeHashes = { _ in [Tool.rebuilt] }
        let old = tool(Tool.built, .developer("Example Inc", team: "TEAM123"))
        let rule = try allowRule(for: old, in: m)
        m.hideConnections(of: old)
        connect(tool(Tool.rebuilt, .developer("Example Inc", team: "TEAM123")), to: m)
        #expect(pin(of: rule.id, in: m) == Tool.rebuilt)
    }


    private func relaunch(savedBoot: Date, boot: Date) async throws -> (kept: Bool, saved: String?) {
        let store = try Store(location: .memory)
        let first = try model(store)
        let group = try #require(first.groups.first)
        let rule = try #require(first.addRule(Rule(action: .allow, condition: RuleCondition(), lifetime: .untilRestart, groupID: group.id)))
        await first.flushPersistence()
        try await store.setSetting(StoreKey.bootTime, String(Int(savedBoot.timeIntervalSince1970)))
        let again = AppModel(store: store)
        again.systemBoot = { boot }
        await again.load()
        await again.flushPersistence()
        return (again.rule(id: rule.id) != nil, try await store.setting(StoreKey.bootTime))
    }

    @Test func untilRestartRulesSurviveARelaunchAfterSleep() async throws {
        let boot = Date().addingTimeInterval(-86_400)
        let drifted = try await relaunch(savedBoot: boot.addingTimeInterval(5 * 3600), boot: boot)
        #expect(drifted.kept && drifted.saved == String(Int(boot.timeIntervalSince1970)))
        #expect(try await relaunch(savedBoot: boot, boot: boot).kept)
    }

    @Test func untilRestartRulesEndWithARestart() async throws {
        let boot = Date().addingTimeInterval(-600)
        #expect(try await !relaunch(savedBoot: boot.addingTimeInterval(-86_400), boot: boot).kept)
        #expect(try await !relaunch(savedBoot: boot.addingTimeInterval(-300), boot: boot).kept)
    }


    @Test func recentlyBlockedEqualsALinearFilterAfterUpdatesInPlace() throws {
        let m = try model()
        var opened: [Connection] = []
        for i in 0..<60 {
            let ago = TimeInterval((i * 397) % 9000)
            let c = i.isMultiple(of: 3)
                ? T.flow(T.browser, host: "s\(i).site.example", ip: "203.0.113.\(i + 1)", ago: ago)
                : blocked(T.slack, host: "c\(i).chat.example", ip: "198.51.100.\(i + 1)", ago: ago)
            opened.append(c)
            m.handle(.opened(c))
        }
        m.refreshConnections()
        for (n, c) in opened.enumerated() where n.isMultiple(of: 4) {
            m.handle(n.isMultiple(of: 8) ? .traffic(id: c.id, bytesSent: 1, bytesReceived: 1, at: Date().addingTimeInterval(-TimeInterval(n)))
                                         : .closed(id: c.id, at: Date().addingTimeInterval(-TimeInterval(n))))
        }
        m.refreshConnections()
        let seen = m.connections.map(\.lastSeen)
        #expect(zip(seen, seen.dropFirst()).allSatisfy { $0 >= $1 })
        let start = Date().addingTimeInterval(-3600)
        let linear = m.connections.filter { c in c.lastRefusal.map { $0.at >= start } ?? false }.map(\.id)
        let found = m.recentlyBlocked().map(\.id)
        #expect(Set(found) == Set(linear) && !found.isEmpty)
    }

    @Test func recentlyBlockedListsOnlyDeniedConnectionsFromTheWindow() throws {
        let m = try model()
        m.handle(.opened(blocked(T.slack, host: "a.chat.example", ip: "203.0.113.1")))
        m.handle(.opened(blocked(T.slack, host: "b.chat.example", ip: "203.0.113.2", ago: 7200)))
        m.handle(.opened(T.flow(T.browser, host: "www.site.example", ip: "203.0.113.3")))
        m.refreshConnections()
        #expect(m.recentlyBlocked().map(\.endpoint.displayHost) == ["a.chat.example"])
    }

    @Test func allowingABlockedConnectionMakesAnOrdinaryRuleWhenThatIsEnough() throws {
        let m = try model()
        m.setMode(.silentDeny)
        let c = blocked(T.slack, host: "a.chat.example", ip: "203.0.113.1")
        m.handle(.opened(c))
        let rule = try #require(m.allowBlocked(c))
        #expect(!rule.isPriority && rule.condition.server == .host("a.chat.example") && rule.condition.port == .any)
        #expect(m.evaluate(ConnectionRequest(app: c.app, endpoint: c.endpoint))?.action == .allow)
    }

    @Test func allowingOverAnEqualDenyMakesAPriorityRule() throws {
        let m = try model()
        let c = blocked(T.slack, host: "a.chat.example", ip: "203.0.113.1")
        let group = try #require(m.groups.first)
        let deny = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref()), server: .host("a.chat.example")), groupID: group.id)))
        m.handle(.opened(c))
        let rule = try #require(m.allowBlocked(c))
        #expect(m.rule(id: rule.id)?.isPriority == true)
        #expect(m.evaluate(ConnectionRequest(app: c.app, endpoint: c.endpoint))?.matchedRuleID == rule.id)
        #expect(m.rule(id: deny.id) != nil)
    }

    @Test func allowAllCanBeUndone() throws {
        let m = try model()
        m.setMode(.silentDeny)
        let list = [blocked(T.slack, host: "a.chat.example", ip: "203.0.113.1"), blocked(T.browser, host: "b.site.example", ip: "203.0.113.2")]
        for c in list { m.handle(.opened(c)) }
        let before = m.rules.count
        let made = m.allowAllBlocked(list)
        #expect(made.count == 2 && m.rules.count == before + 2)
        m.removeRules(made)
        #expect(m.rules.count == before)
    }

    @Test func allowingWhilePausedStillMakesARuleThatWins() throws {
        let m = try model()
        let c = blocked(T.slack, host: "a.chat.example", ip: "203.0.113.1")
        let group = try #require(m.groups.first)
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref()), server: .host("a.chat.example")), groupID: group.id))
        m.handle(.opened(c))
        m.pauseProtection(for: 600)
        let rule = try #require(m.allowBlocked(c))
        #expect(m.rule(id: rule.id)?.isPriority == true)
        m.refreshConnections()
        #expect(m.recentlyBlocked().map(\.isDenied) == [false])
        #expect(m.recentlyDenied().map(\.isDenied) == [false])
        #expect(m.allowBlocked(c)?.id == rule.id && m.rules.filter { $0.action == .allow }.count == 1)
    }

    @Test func allowAllMakesOneRulePerAppAndServer() throws {
        let m = try model()
        m.setMode(.silentDeny)
        let tcp = blocked(T.slack, host: "a.chat.example", ip: "203.0.113.1")
        let quic = Connection(app: T.slack, endpoint: Endpoint(host: "a.chat.example", ip: "203.0.113.1", port: 443, transport: .quic),
                              state: .blocked, verdict: tcp.verdict)
        for c in [tcp, quic] { m.handle(.opened(c)) }
        let made = m.allowAllBlocked([tcp, quic])
        #expect(made.count == 1 && m.rules.filter { $0.action == .allow }.count == 1)
    }


    @Test func priorityCanBeSetAndCleared() throws {
        let m = try model()
        let group = try #require(m.groups.first)
        let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(), groupID: group.id)))
        m.setRulePriority(rule.id, true)
        #expect(m.rule(id: rule.id)?.isPriority == true && m.engineConfiguration.rules.first { $0.id == rule.id }?.isPriority == true)
        m.setRulePriority(rule.id, false)
        #expect(m.rule(id: rule.id)?.isPriority == false)
    }

    @Test func allowingAChangedProgramMovesItsRulesToTheNewBuild() async throws {
        let m = try model()
        m.setMode(.silentDeny)
        let group = try #require(m.groups.first)
        let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(Tool.app(Tool.built).ref())), groupID: group.id)))
        let alert = PendingAlert(app: Tool.app(Tool.rebuilt), endpoint: Endpoint(host: "registry.example", ip: "203.0.113.9", port: 443, transport: .tcp))
        #expect(m.changedProgramRules(for: alert.app).map(\.id) == [rule.id])
        let count = m.rules.count
        await m.resolveAlert(alert, decision: AlertDecision(action: .allow, serverScope: .host, remember: .forever))
        #expect(m.rules.count == count)
        guard case .app(let ref) = m.rule(id: rule.id)?.condition.app else { Issue.record("rule lost its app"); return }
        #expect(ref.pinnedHash == Tool.rebuilt && m.changedProgramRules(for: alert.app).isEmpty)
    }

    @Test func denyingAChangedProgramKeepsTheOldPin() async throws {
        let m = try model()
        let group = try #require(m.groups.first)
        let rule = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(Tool.app(Tool.built).ref())), groupID: group.id)))
        let alert = PendingAlert(app: Tool.app(Tool.rebuilt), endpoint: Endpoint(host: "registry.example", ip: "203.0.113.9", port: 443, transport: .tcp))
        await m.resolveAlert(alert, decision: AlertDecision(action: .deny, serverScope: .host, remember: .forever))
        guard case .app(let ref) = m.rule(id: rule.id)?.condition.app else { Issue.record("rule lost its app"); return }
        #expect(ref.pinnedHash == Tool.built)
        #expect(m.evaluate(ConnectionRequest(app: alert.app, endpoint: alert.endpoint))?.action == .deny)
    }

    @Test func applicationGroupMembersAreNeverPinned() throws {
        let m = try model()
        let group = m.addAppGroup(name: "Tools", members: [Tool.app(Tool.built).ref()])
        #expect(group.members.allSatisfy { $0.pinnedHash == nil })
        var edited = group
        edited.members.append(Tool.app(Tool.rebuilt).ref())
        m.updateAppGroup(edited)
        #expect(m.appGroups.first { $0.id == group.id }?.members.allSatisfy { $0.pinnedHash == nil } == true)
    }

    @Test func theRuleEditorPinsPathRulesUnlessUpdatesAreAllowed() throws {
        let group = UUID()
        var unpinned = Tool.app(Tool.built).ref()
        unpinned.pinnedHash = nil
        var draft = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(), groupID: group))
        draft.codeHash = { _ in Tool.rebuilt }
        draft.appKind = .app
        draft.appRef = unpinned
        draft.isPriority = true
        guard case .success(let pinned) = draft.build(), case .app(let ref) = pinned.condition.app else { Issue.record("draft did not build"); return }
        #expect(ref.pinnedHash == Tool.rebuilt && pinned.isPriority)

        var reopened = RuleDraft(rule: pinned)
        #expect(!reopened.allowUpdatesAtPath && reopened.isPriority)
        reopened.allowUpdatesAtPath = true
        guard case .success(let any) = reopened.build(), case .app(let anyRef) = any.condition.app else { Issue.record("draft did not build"); return }
        #expect(anyRef.pinnedHash == nil)
    }
}
