import Foundation
import AppKit
import Observation
import Testing
import ENGFCore
@testable import ENGFUI

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.withLock { value } }
    func set() { lock.withLock { value = true } }
}

@MainActor
@Suite("Live updates") struct LiveUpdateTests {
    struct Generator: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state = state &* 6364136223846793005 &+ 1442695040888963407
            return state
        }
    }

    private static func listedBefore(_ a: Connection, _ b: Connection) -> Bool {
        a.lastSeen != b.lastSeen ? a.lastSeen > b.lastSeen : a.id < b.id
    }

    private func isOrdered(_ list: ConnectionList) -> Bool {
        zip(list, list.dropFirst()).allSatisfy { Self.listedBefore($0, $1) }
    }

    @Test func aRowWhereOneConnectionClosedAndAnotherMovesDataIsOpen() {
        let m = AppModel.preview
        let c = T.flow(T.slack, host: "push.example", ip: "203.0.113.9")
        m.handle(.opened(c))
        m.handle(.opened(c))
        m.handle(.closed(id: c.id, at: Date()))
        #expect(m.flows[c.id]?.state == .closed && m.flows[c.id]?.isLive == false)
        m.handle(.traffic(id: c.id, bytesSent: 1, bytesReceived: 1, at: Date()))
        #expect(m.flows[c.id]?.state == .established && m.flows[c.id]?.isLive == true)
        m.handle(.closed(id: c.id, at: Date()))
        #expect(m.flows[c.id]?.state == .closed && m.flows[c.id]?.isLive == false)
    }

    @Test func theListUpdatedInPlaceEqualsAFullSort() {
        let m = AppModel.preview
        var random = Generator(state: 42)
        let base = Date().addingTimeInterval(-10_000)
        var ids: [String] = []
        for step in 0..<400 {
            for _ in 0..<Int.random(in: 1...6, using: &random) {
                let at = base.addingTimeInterval(Double(step * 10 + Int.random(in: -200...9, using: &random)))
                switch Int.random(in: 0..<4, using: &random) {
                case 0, 1:
                    var c = T.flow(Bool.random(using: &random) ? T.slack : T.browser, host: "h\(Int.random(in: 0..<120, using: &random)).example", ip: "203.0.113.9")
                    c.firstSeen = at; c.lastSeen = at
                    ids.append(c.id)
                    m.handle(.opened(c))
                case 2:
                    if let id = ids.randomElement(using: &random) { m.handle(.traffic(id: id, bytesSent: 10, bytesReceived: 20, at: at)) }
                default:
                    if let id = ids.randomElement(using: &random) { m.handle(.closed(id: id, at: at)) }
                }
            }
            m.refreshConnections()
            #expect(m.flows.changed.isEmpty)
            let expected = ConnectionList(m.flows.values.sorted(by: Self.listedBefore))
            #expect(m.connections == expected, "step \(step)")
            if m.connections != expected { return }
        }
        #expect(m.connections.count > 100 && isOrdered(m.connections))
    }

    @Test func aVerdictChangeKeepsTheFlowInPlace() {
        let m = T.model()
        let before = m.connections.map(\.id)
        let id = before[2]
        m.flows[id]?.verdict = Verdict(action: .deny, source: .modeDefault(.alert), reason: "changed")
        m.flowChanged(id)
        m.refreshConnections()
        #expect(m.connections.map(\.id) == before && m.connections[2].isDenied)
    }

    @Test func rangeQueriesReadTheHeadOfTheList() {
        let m = AppModel.preview
        for (i, ago) in [5.0, 400, 4000, 90_000].enumerated() {
            m.handle(.opened(T.flow(T.slack, host: "h\(i).example", ip: "203.0.113.\(i)", ago: ago)))
        }
        m.refreshConnections()
        #expect(m.connectionsInRange(.m5).count == 1 && m.connectionsInRange(.h1).count == 2 && m.connectionsInRange(.h24).count == 3)
        #expect(m.connectionsSince(.distantPast).count == 4 && m.connectionsSince(Date()).isEmpty)
        #expect(m.connectionCount == m.connectionsInRange(m.monitorRange).count)
    }

    @Test func housekeepingDropsTheFlowsPastRetention() {
        let m = AppModel.preview
        m.updateSettings { $0.historyRetentionDays = 1 }
        m.handle(.opened(T.flow(T.slack, host: "new.example", ip: "203.0.113.1", ago: 60)))
        m.handle(.opened(T.flow(T.slack, host: "old.example", ip: "203.0.113.2", ago: 3 * 86_400)))
        m.handle(.opened(T.flow(T.browser, host: "older.example", ip: "203.0.113.3", ago: 9 * 86_400)))
        m.housekeeping(Date())
        #expect(m.connections.map(\.endpoint.host) == ["new.example"] && m.flows.count == 1)
    }

    @Test func anIdleSecondChangesNothingObserved() {
        let m = T.model()
        let start = Date(timeIntervalSince1970: 1_800_000_003)
        m.clock = { start }
        m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 500, bytesOut: 100))
        m.secondTick(1)
        m.secondTick(2)
        #expect(m.liveInRate == 0 && m.appRates.isEmpty)

        let revision = m.trafficRevision
        let report = m.trafficReport(range: .h24)
        let fired = Flag()
        withObservationTracking {
            _ = (m.liveInRate, m.liveOutRate, m.appRates, m.trafficRevision, m.connections, m.blocklists, m.rules)
        } onChange: { fired.set() }
        m.clock = { start.addingTimeInterval(1) }
        m.secondTick(3)
        m.clock = { start.addingTimeInterval(2) }
        m.secondTick(4)
        #expect(!fired.isSet && m.trafficRevision == revision)
        #expect(m.trafficReport(range: .h24) == report)

        m.clock = { start.addingTimeInterval(8) }
        m.secondTick(6)
        #expect(fired.isSet && m.trafficRevision == revision + 1)

        let next = m.trafficRevision
        m.handle(.opened(T.flow(T.browser, host: "late.example", ip: "203.0.113.7")))
        m.secondTick(7)
        #expect(m.trafficRevision == next + 1 && m.connections.contains { $0.endpoint.host == "late.example" })
    }

    @Test func monitorRowsKeepTheirPlaceWhileHeld() async throws {
        let m = AppModel.preview
        let now = Date()
        func open(_ app: AppIdentity, _ host: String, ago: TimeInterval) -> String {
            let c = T.flow(app, host: host, ip: "203.0.113.1", ago: ago)
            m.handle(.opened(c))
            return c.id
        }
        let a = open(T.slack, "a.chat.example", ago: 30)
        let b = open(T.slack, "b.chat.example", ago: 20)
        let site = open(T.browser, "www.site.example", ago: 10)
        m.refreshConnections()

        let vm = MonitorViewModel()
        vm.start(model: m)
        defer { vm.stop() }
        #expect(vm.groups.map(\.title) == ["Browser", "Slack"])
        #expect(vm.groups[1].servers.map(\.title) == ["b.chat.example", "a.chat.example"])

        vm.pointer(true, over: .list)
        #expect(vm.holdsRowOrder)
        vm.refresh()
        m.handle(.traffic(id: a, bytesSent: 5, bytesReceived: 7, at: now))
        m.handle(.opened(T.flow(T.slack, host: "c.chat.example", ip: "203.0.113.5", ago: -1)))
        let finder = AppIdentity(name: "Finder", bundleID: "com.example.finder", path: "/System/Finder", signing: .apple)
        m.handle(.opened(T.flow(finder, host: "files.example", ip: "203.0.113.6", ago: -2)))
        m.refreshConnections()
        vm.refresh()
        #expect(vm.groups.map(\.title) == ["Browser", "Slack", "Finder"])
        #expect(vm.groups[1].servers.map(\.title) == ["b.chat.example", "a.chat.example", "c.chat.example"])
        #expect(vm.rowsByID[a]?.received == 7 && vm.rowsByID[b]?.received == 0)

        vm.sortOrder = [KeyPathComparator(\MonitorRow.title)]
        vm.refresh()
        #expect(vm.groups.map(\.title) == ["Browser", "Finder", "Slack"])
        vm.sortOrder = [KeyPathComparator(\MonitorRow.lastSeen, order: .reverse)]
        vm.refresh()

        vm.holdReleaseDelay = .milliseconds(20)
        vm.pointer(false, over: .list)
        #expect(vm.holdsRowOrder)
        vm.pointer(true, over: .inspector)
        try await Task.sleep(for: .milliseconds(150))
        #expect(vm.holdsRowOrder)
        m.handle(.traffic(id: site, bytesSent: 1, bytesReceived: 1, at: now.addingTimeInterval(10)))
        m.refreshConnections()
        vm.refresh()
        #expect(vm.groups.map(\.title) == ["Finder", "Slack", "Browser"])

        vm.pointer(false, over: .inspector)
        #expect(vm.holdsRowOrder)
        for _ in 0..<200 where vm.holdsRowOrder { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!vm.holdsRowOrder)
        vm.refresh()
        #expect(vm.groups.map(\.title) == ["Browser", "Finder", "Slack"])
        #expect(vm.groups[2].servers.map(\.title) == ["c.chat.example", "a.chat.example", "b.chat.example"])
    }

    @Test func matchCountersAreWrittenOncePerTickAndAreNotARuleEdit() throws {
        let m = AppModel.preview
        let rule = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: m.groups[0].id)))
        let revision = m.analysisRevision
        let at = Date()
        for i in 0..<3 {
            var c = T.flow(T.slack, host: "h\(i).chat.example", ip: "203.0.113.\(i + 1)", action: .deny, count: 2)
            c.verdict = Verdict(action: .deny, source: .rule(rule.id), reason: "test")
            c.lastSeen = at.addingTimeInterval(Double(i))
            m.handle(.opened(c))
        }
        #expect(m.rule(id: rule.id)?.matchCount == 0)
        m.secondTick(1)
        #expect(m.rule(id: rule.id)?.matchCount == 6)
        #expect(m.rule(id: rule.id)?.lastMatchedAt == at.addingTimeInterval(2))
        #expect(m.dirtyRuleIDs.contains(rule.id))
        #expect(m.analysisRevision == revision)
    }

    @Test func monitorSortsEachColumnAndSettlesEqualValuesById() {
        let m = AppModel.preview
        m.handle(.opened(T.flow(T.slack, host: "b.chat.example", ip: "203.0.113.2", sent: 5, ago: 30)))
        m.handle(.opened(T.flow(T.slack, host: "a10.chat.example", ip: "203.0.113.1", sent: 5, ago: 20)))
        m.handle(.opened(T.flow(T.slack, host: "a9.chat.example", ip: "203.0.113.3", sent: 9, ago: 10)))
        m.refreshConnections()
        let vm = MonitorViewModel()
        vm.start(model: m)
        defer { vm.stop() }
        func servers() -> [String] { vm.groups[0].servers.map(\.title) }
        #expect(servers() == ["a9.chat.example", "a10.chat.example", "b.chat.example"])
        vm.sortOrder = [KeyPathComparator(\MonitorRow.sent, order: .reverse)]
        vm.refresh()
        #expect(servers() == ["a9.chat.example", "a10.chat.example", "b.chat.example"])
        vm.sortOrder = [KeyPathComparator(\MonitorRow.sent)]
        vm.refresh()
        #expect(servers() == ["a10.chat.example", "b.chat.example", "a9.chat.example"])
        vm.sortOrder = [KeyPathComparator(\MonitorRow.title)]
        vm.refresh()
        #expect(servers() == ["a9.chat.example", "a10.chat.example", "b.chat.example"])
        vm.sortOrder = [KeyPathComparator(\MonitorRow.title, order: .reverse)]
        vm.refresh()
        #expect(servers() == ["b.chat.example", "a10.chat.example", "a9.chat.example"])
    }

    @Test func hidingTheInspectorLetsGoOfTheRows() async throws {
        let vm = MonitorViewModel()
        vm.holdReleaseDelay = .milliseconds(10)
        vm.pointer(true, over: .inspector)
        #expect(vm.holdsRowOrder)
        vm.pointer(false, over: .inspector)
        for _ in 0..<200 where vm.holdsRowOrder { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!vm.holdsRowOrder)
    }

    @Test func alertsFoldOnlyWhenOneAnswerFitsThemAll() {
        let queue = AlertQueue()
        let endpoint = Endpoint(host: "peer.example", ip: "203.0.113.1", port: 8080, transport: .tcp)
        let out = PendingAlert(app: T.slack, endpoint: endpoint)
        queue.enqueue(out)
        queue.enqueue(PendingAlert(app: T.slack, endpoint: endpoint))
        queue.enqueue(PendingAlert(app: T.slack, endpoint: endpoint, direction: .incoming))
        queue.enqueue(PendingAlert(app: T.slack, endpoint: Endpoint(host: "peer.example", ip: "203.0.113.1", port: 8080, transport: .udp)))
        #expect(queue.alerts.count == 3 && queue.alerts[0].attemptCount == 2)
        #expect(queue.resolve(out).count == 2 && queue.alerts.map(\.direction) == [.incoming, .outgoing])
    }

    @Test func aWithdrawnAlertLeavesTheQueueAndItsDuplicatesStay() {
        let queue = AlertQueue()
        let m = AppModel(store: try! Store(location: .memory), alertQueue: queue)
        let endpoint = Endpoint(host: "a.chat.example", ip: "203.0.113.1", port: 443, transport: .tcp)
        let first = PendingAlert(app: T.slack, endpoint: endpoint), second = PendingAlert(app: T.slack, endpoint: endpoint)
        let other = PendingAlert(app: T.browser, endpoint: endpoint)
        for a in [first, second, other] { m.enqueueAlert(a) }
        #expect(m.pendingAlerts.map(\.id) == [first.id, other.id] && m.pendingAlerts[0].attemptCount == 2)

        m.handle(.alertWithdrawn(id: first.id))
        #expect(m.pendingAlerts.map(\.id) == [second.id, other.id] && m.pendingAlerts[0].attemptCount == 1)
        #expect(queue.resolve(second).map(\.id) == [second.id])
        m.handle(.alertWithdrawn(id: other.id))
        m.handle(.alertWithdrawn(id: UUID()))
        #expect(m.pendingAlerts.isEmpty)
        m.enqueueAlert(first)
        #expect(m.pendingAlerts.count == 1)
    }

    @Test func storedFlowsAreNotLiveAfterARestart() async throws {
        let store = try Store(location: .memory)
        var open = T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1")
        open.isLive = true; open.state = .established
        let denied = T.flow(T.browser, host: "ads.example", ip: "203.0.113.2", action: .deny)
        try await store.save(connections: [open, denied])
        let m = AppModel(store: store)
        await m.load()
        #expect(m.connections.count == 2 && !m.connections.contains { $0.isLive })
        #expect(m.connection(id: open.id)?.state == .closed && m.connection(id: denied.id)?.state == .blocked)
    }

    @Test func theAlertTakesTheKeyboardOnlyFromENGFItself() {
        #expect(AlertPanelController.takesKeyboard(appIsActive: true, typingInOwnTextField: false))
        #expect(!AlertPanelController.takesKeyboard(appIsActive: true, typingInOwnTextField: true))
        #expect(!AlertPanelController.takesKeyboard(appIsActive: false, typingInOwnTextField: false))
    }

    @Test func aClosedAlertPanelReturnsOnlyForANewAlert() {
        let a = UUID(), b = UUID(), c = UUID()
        #expect(AlertPanelController.reopens(waiting: [a], closed: []))
        #expect(!AlertPanelController.reopens(waiting: [a, b], closed: [a, b]))
        #expect(!AlertPanelController.reopens(waiting: [b], closed: [a, b]))
        #expect(AlertPanelController.reopens(waiting: [a, b, c], closed: [a, b]))
    }

    @Test func theAlertIsCentredInTheUpperPartOfTheScreen() {
        let visible = NSRect(x: 100, y: 50, width: 1600, height: 1000)
        let size = NSSize(width: 464, height: 520)
        let p = AlertPanelController.alertTopLeft(size: size, in: visible)
        #expect(p.x + size.width / 2 == visible.midX)
        #expect(p.y == visible.maxY - 144)
        #expect(p.y - size.height > visible.minY)
        #expect(AlertPanelController.alertTopLeft(size: NSSize(width: 464, height: 1200), in: visible).y == visible.maxY)
    }
}
