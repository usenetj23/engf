import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

private final class AnsweringBackend: FilterBackend, @unchecked Sendable {
    let id = "answering"
    let statusStream = AsyncStream.makeStream(of: FilterStatus.self).stream
    let connectionEvents = AsyncStream.makeStream(of: ConnectionEvent.self).stream
    let trafficSamples = AsyncStream.makeStream(of: TrafficSampleEvent.self).stream
    let pendingAlerts = AsyncStream.makeStream(of: PendingAlert.self).stream
    private let lock = NSLock()
    private var answers: [(PendingAlert, AlertDecision)] = []

    var resolved: [(alert: PendingAlert, decision: AlertDecision)] { lock.withLock { answers.map { ($0.0, $0.1) } } }
    func start() async {}
    func stop() async {}
    func apply(configuration: FilterConfiguration) async {}
    func setEnabled(_ enabled: Bool) async {}
    func resolve(alert: PendingAlert, decision: AlertDecision) async { lock.withLock { answers.append((alert, decision)) } }
}

private struct FailingLoginItem: LoginItemControlling {
    struct Refused: Error {}
    var status: LoginItemStatus { .disabled }
    func setEnabled(_ enabled: Bool) throws { throw Refused() }
    func openSystemSettings() {}
}

@MainActor
@Suite("Model pinning") struct ModelPinningTests {
    private func alert(_ app: AppIdentity = T.slack, host: String, ip: String, port: UInt16 = 443) -> PendingAlert {
        PendingAlert(app: app, endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp))
    }

    private func rule(_ host: String, in group: UUID, action: RuleAction = .allow) -> Rule {
        Rule(action: action, condition: RuleCondition(server: .domain(host)), groupID: group)
    }


    @Test func newRulesGoToTheEndOfTheirOwnGroup() {
        let m = AppModel.preview
        let first = m.defaultGroup!.id
        let second = m.addGroup(name: "Second").id
        let a = m.addRule(rule("a.example", in: first))!
        let b = m.addRule(rule("b.example", in: second))!
        let c = m.addRule(rule("c.example", in: first))!
        #expect([a.sortOrder, b.sortOrder, c.sortOrder] == [Int]([0, 0, 1]))
        m.moveRule(a.id, toGroup: second)
        #expect(m.rule(id: a.id)?.groupID == second && m.rule(id: a.id)?.sortOrder == 1)
    }

    @Test func savingSeveralRulesSkipsAnInvalidOneAndStampsTheRest() {
        let m = AppModel.preview
        let g = m.defaultGroup!.id
        let a = m.addRule(rule("a.example", in: g))!
        let b = m.addRule(rule("b.example", in: g))!
        var good = a; good.action = .deny
        var bad = b; bad.condition.server = .host("not valid")
        m.updateRules([good, bad])
        #expect(m.rule(id: a.id)?.action == .deny && m.rule(id: a.id)?.modifiedAt != nil)
        #expect(m.rule(id: b.id)?.condition.server == .domain("b.example"))
        #expect(m.lastError?.title == "Can’t save the rule")
    }

    @Test func deletingClearsTheSelectionAndDuplicatesAreNamedCopies() {
        let m = AppModel.preview
        let g = m.defaultGroup!.id
        var named = rule("a.example", in: g); named.name = "Mail"
        let a = m.addRule(named)!
        let plain = m.addRule(rule("b.example", in: g))!
        #expect(m.duplicateRule(a.id)?.name == "Mail copy")
        #expect(m.duplicateRule(plain.id)?.name == "")
        m.selectedRuleID = a.id
        m.deleteRules([a.id, plain.id])
        #expect(m.selectedRuleID == nil && m.rule(id: a.id) == nil && m.rules.count == 2)
    }

    @Test func movingRulesInsideAGroupRenumbersThem() {
        let m = AppModel.preview
        let group = m.defaultGroup!
        let a = m.addRule(rule("a.example", in: group.id))!
        let b = m.addRule(rule("b.example", in: group.id))!
        let c = m.addRule(rule("c.example", in: group.id))!
        m.moveRules(in: group, fromOffsets: IndexSet(integer: 2), toOffset: 0)
        #expect(m.rules(in: group).map(\.id) == [c.id, a.id, b.id])
    }

    @Test func appGroupWithRulesIsKeptUnlessItsRulesGoToo() {
        let m = AppModel.preview
        let apps = m.addAppGroup(name: "Chat", members: [T.slack.ref()])
        let r = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .group(apps.id)), groupID: m.defaultGroup!.id))!
        #expect(!m.deleteAppGroup(apps.id, deletingRules: false))
        #expect(m.appGroups.count == 1 && m.rule(id: r.id) != nil)
        #expect(m.deleteAppGroup(apps.id, deletingRules: true))
        #expect(m.appGroups.isEmpty && m.rule(id: r.id) == nil)
    }

    @Test func appWideDecisionMakesOneRuleAndUpdatesIt() {
        let m = AppModel.preview
        let denied = m.setAppWideDecision(.deny, for: T.slack)!
        #expect(denied.condition.direction == .both && denied.condition.server == .any)
        m.setRuleEnabled(denied.id, false)
        let again = m.setAppWideDecision(.deny, for: T.slack)!
        #expect(again.id == denied.id && m.rule(id: denied.id)?.isEnabled == true && m.rules.count == 1)
        #expect(m.setAppWideDecision(.allow, for: T.slack)?.condition.direction == .outgoing)
    }

    @Test func untilQuitRulesOfOtherAppsStayWhenOneQuits() {
        let m = AppModel.preview
        let g = m.defaultGroup!.id
        let slack = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.slack.ref())), lifetime: .untilQuit, groupID: g))!
        let browser = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.browser.ref())), lifetime: .untilQuit, groupID: g))!
        let forever = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.slack.ref())), groupID: g))!
        m.appDidQuit(appID: T.slack.bundleID!)
        #expect(m.rule(id: slack.id) == nil && m.rule(id: browser.id) != nil && m.rule(id: forever.id) != nil)
    }

    @Test func rulesReachTheStore() async throws {
        let m = AppModel.preview
        let g = m.defaultGroup!.id
        let a = m.addRule(rule("a.example", in: g))!
        let b = m.addRule(rule("b.example", in: g))!
        m.setRulesEnabled([a.id], false)
        m.deleteRule(b.id)
        await m.flushPersistence()
        let saved = try await m.store.loadSnapshot().rules
        #expect(saved.map(\.id) == [a.id] && saved[0].isEnabled == false)
    }


    @Test func deletingAGroupTakesItsRulesAndLeavesProfiles() {
        let m = AppModel.preview
        let g = m.addGroup(name: "Work")
        let r = m.addRule(rule("a.example", in: g.id))!
        #expect(m.activeProfile!.enabledGroupIDs.contains(g.id))
        #expect(m.deleteGroup(g.id))
        #expect(m.rule(id: r.id) == nil && !m.activeProfile!.enabledGroupIDs.contains(g.id))
        #expect(!m.deleteGroup(g.id))
    }

    @Test func onlyOneProfileIsTheFallback() {
        let m = AppModel.preview
        let first = m.activeProfile!
        let other = m.addProfile(name: "Other")
        #expect(!other.isFallback && other.sortOrder == first.sortOrder + 1)
        var cleared = first; cleared.isFallback = false
        m.updateProfile(cleared)
        #expect(m.profiles.first { $0.id == first.id }!.isFallback)
        m.releaseFallback(first.id)
        #expect(m.profiles.filter(\.isFallback).map(\.id) == [other.id])
        let copy = m.duplicateProfile(other.id)!
        #expect(copy.name == "Other copy" && !copy.isFallback && !copy.autoSwitch)
        #expect(m.deletionBlocker(for: m.profiles.first { $0.id == other.id }!) != nil)
        #expect(m.deletionBlocker(for: m.activeProfile!)?.contains("is active") == true)
        #expect(m.deleteProfile(copy.id))
    }

    @Test func bootstrapMakesOneGroupAndAFallbackProfile() {
        let m = AppModel.preview
        #expect(m.groups.map(\.name) == ["My Rules"])
        #expect(m.profiles.count == 1 && m.profiles[0].isFallback && m.profiles[0].mode == .alert)
        #expect(m.activeProfileID == m.profiles[0].id && m.profiles[0].enabledGroupIDs == Set(m.groups.map(\.id)))
    }

    @Test func aSingleFallbackIsChosenByOrderThenName() {
        let m = AppModel.preview
        let b = m.addProfile(name: "B")
        let a = m.addProfile(name: "A")
        for i in m.profiles.indices { m.profiles[i].isFallback = true; m.profiles[i].sortOrder = m.profiles[i].id == m.activeProfileID ? 5 : 1 }
        m.enforceSingleFallback()
        #expect(m.profiles.filter(\.isFallback).map(\.id) == [a.id])
        for i in m.profiles.indices { m.profiles[i].isFallback = false }
        m.enforceSingleFallback()
        #expect(m.profiles.filter(\.isFallback).map(\.id) == [a.id])
        _ = b
    }


    @Test func answeringAllAlertsSharesIdenticalRules() async {
        let backend = AnsweringBackend()
        let queue = AlertQueue()
        let m = AppModel(store: try! Store(location: .memory), backend: backend, alertQueue: queue)
        m.bootstrapDefaults(); m.isLoaded = true
        m.updateSettings { $0.markAutoRulesUnapproved = true }
        let existing = m.addRule(rule("x.example", in: m.defaultGroup!.id))!
        queue.enqueue(alert(host: "a.chat.example", ip: "203.0.113.1"))
        queue.enqueue(alert(host: "b.chat.example", ip: "203.0.113.2"))
        queue.enqueue(alert(T.browser, host: "www.site.example", ip: "203.0.113.3"))
        await m.resolveAllAlerts(decision: AlertDecision(action: .deny, serverScope: .domain, portScope: .one, remember: .forever))
        let made = m.rules.filter { $0.id != existing.id }.sorted { $0.sortOrder < $1.sortOrder }
        #expect(made.count == 2 && made.allSatisfy(\.isUnapproved) && made.map(\.sortOrder) == [Int]([1, 2]))
        #expect(queue.alerts.isEmpty && backend.resolved.count == 3)
    }

    @Test func quickAnswerRemembersForeverWhenTheDefaultIsOnce() async {
        let m = AppModel.preview
        m.updateSettings { $0.defaultAlertRemember = .once }
        await m.quickResolve(alert(host: "wss.chat.example", ip: "203.0.113.1"), .allow)
        #expect(m.rules.count == 1 && m.rules[0].lifetime == .forever)
    }

    @Test func alertsOffLetHeldConnectionsThroughOnce() async throws {
        let backend = AnsweringBackend()
        let queue = AlertQueue()
        let m = AppModel(store: try Store(location: .memory), backend: backend, alertQueue: queue)
        m.bootstrapDefaults(); m.isLoaded = true
        m.updateSettings { $0.showAlerts = false }
        m.enqueueAlert(alert(host: "wss.chat.example", ip: "203.0.113.1"))
        for _ in 0..<50 where backend.resolved.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        #expect(queue.alerts.isEmpty)
        #expect(backend.resolved.map(\.decision.action) == [.allow] && backend.resolved[0].decision.remember == .once)
        #expect(backend.resolved[0].decision.origin == .alertsOff)
    }

    @Test func aFullQueueIsReportedOnce() {
        let m = AppModel.preview
        m.alertQueueOverflowed(alert(host: "a.example", ip: "203.0.113.1"))
        let first = m.lastError
        #expect(first?.title == "Too many alerts are waiting")
        m.lastError = nil
        m.alertQueueOverflowed(alert(host: "b.example", ip: "203.0.113.2"))
        #expect(m.lastError == nil)
    }

    @Test func committingTheEditorForAnAlertAnswersIt() async throws {
        let backend = AnsweringBackend()
        let queue = AlertQueue()
        let m = AppModel(store: try Store(location: .memory), backend: backend, alertQueue: queue)
        m.bootstrapDefaults(); m.isLoaded = true
        let waiting = alert(host: "wss.chat.example", ip: "203.0.113.1")
        queue.enqueue(waiting)
        m.presentNewRuleEditor(for: waiting)
        let request = try #require(m.ruleEditorRequest)
        #expect(request.isNew && request.context == "From the connection to wss.chat.example")
        #expect(m.commitRuleEditor(request))
        #expect(m.ruleEditorRequest == nil && m.selectedRuleID == request.rule.id && queue.alerts.isEmpty)
        for _ in 0..<50 where backend.resolved.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        #expect(backend.resolved.map(\.decision.action) == [request.rule.action])
    }


    @Test func settingsChangesAreSavedAndReported() async throws {
        let m = AppModel.preview
        var reported = 0
        m.onSettingsChanged = { _ in reported += 1 }
        m.updateSettings { $0.playAlertSound = $0.playAlertSound }
        #expect(reported == 0)
        let wanted = !m.settings.playAlertSound
        m.updateSettings { $0.playAlertSound = wanted }
        #expect(reported == 1 && m.settings.playAlertSound == wanted)
        m.setNote("work laptop", for: T.slack.ref())
        #expect(m.note(for: T.slack.ref()) == "work laptop")
        await m.flushPersistence()
        let saved = try await m.store.loadAppSettings()
        #expect(saved.playAlertSound == wanted && saved.appNotes[T.slack.bundleID!] == "work laptop")
    }

    @Test func aRefusedLoginItemStaysOffAndSaysWhy() {
        let m = AppModel.preview
        m.loginItem = FailingLoginItem()
        m.updateSettings { $0.launchAtLogin = true }
        #expect(!m.settings.launchAtLogin && m.lastError?.title == "Couldn’t open eNGF at login")
    }

    @Test func hidingLocationsLeavesTheCountryGrouping() {
        let m = AppModel.preview
        m.updateSettings { $0.showLocations = true }
        m.monitorGrouping = .countries
        m.updateSettings { $0.showLocations = false }
        #expect(m.monitorGrouping == .apps)
    }


    @Test func mergingRulesReusesAGroupOfTheSameName() throws {
        let source = AppModel.preview
        let work = source.addGroup(name: "Work")
        source.addRule(rule("a.example", in: work.id))
        let data = try source.exportRulesJSON()
        let m = AppModel.preview
        let local = m.addGroup(name: "Work")
        let summary = try m.importRules(from: data)
        #expect(summary.addedRules == 1 && summary.addedGroups == 0)
        #expect(m.rules.first?.groupID == local.id && m.groups.count == 2)
        let other = AppModel.preview
        let added = try other.importRules(from: data)
        let made = other.groups.first { $0.name == "Work" }!
        #expect(added.addedGroups == 1 && other.activeProfile!.enabledGroupIDs.contains(made.id))
    }

    @Test func sessionRulesEndAtLaunch() async {
        let m = AppModel.preview
        let g = m.defaultGroup!.id
        let now = Date()
        m.clock = { now }
        let quit = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .domain("a.example")), lifetime: .untilQuit, groupID: g))!
        let past = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .domain("b.example")), lifetime: .until(now.addingTimeInterval(-1)), groupID: g))!
        let future = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .domain("c.example")), lifetime: .until(now.addingTimeInterval(60)), groupID: g))!
        let restart = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .domain("d.example")), lifetime: .untilRestart, groupID: g))!
        await m.purgeSessionRules()
        #expect(m.rule(id: quit.id) == nil && m.rule(id: past.id) == nil)
        #expect(m.rule(id: future.id) != nil && m.rule(id: restart.id) != nil)
    }

    @Test func dailyCountersResetOncePerDay() {
        let m = AppModel.preview
        m.blocklists = [Blocklist(name: "L", source: .imported(path: "/tmp/l.txt"), entries: [])]
        m.blocklists[0].blockedToday = 4
        let day = Date()
        m.resetDailyCounters(now: day)
        #expect(m.blocklists[0].blockedToday == 0)
        m.blocklists[0].blockedToday = 2
        m.resetDailyCounters(now: day)
        #expect(m.blocklists[0].blockedToday == 2)
    }


    @Test func connectionsGroupByAppInOrderOfActivity() {
        let m = T.model()
        let groups = m.connectionGroups(by: .apps, range: .h24, applySearch: false)
        #expect(Set(groups.map(\.title)) == ["Slack", "Browser"])
        let browser = groups.first { $0.title == "Browser" }!
        #expect(browser.verdict == .mixed && browser.connections.count == 2 && browser.id == "apps:\(T.browser.id)")
        let byCountry = m.connectionGroups(by: .countries, range: .h24, applySearch: false)
        #expect(byCountry.first { $0.countryCode == "DE" }?.title == "Germany")
    }

    @Test func profileSummariesNameTheProfiles() {
        let m = AppModel.preview
        let g = m.defaultGroup!
        #expect(m.profileSummary(for: g) == "All profiles")
        let other = m.addProfile(name: "Other")
        m.setGroup(g.id, enabled: false, in: other.id)
        #expect(m.profileSummary(for: g) == m.activeProfile!.name)
        m.setGroup(g.id, enabled: false, in: m.activeProfileID!)
        #expect(m.profileSummary(for: g) == "No profiles")
    }

    @Test func withoutProfilesEverythingIsUsedByAllProfiles() throws {
        let m = AppModel(store: try Store(location: .memory))
        let list = Blocklist(name: "List", source: .imported(path: "/tmp/list.txt"), entries: [])
        #expect(m.profiles.isEmpty)
        #expect(m.profileSummary(for: list) == "All profiles")
    }
}
