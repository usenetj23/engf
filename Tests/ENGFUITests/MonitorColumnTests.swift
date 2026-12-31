import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Monitor columns")
struct MonitorColumnTests {
    private func connection(_ ip: String, count: Int, sent: UInt64, first: TimeInterval) -> Connection {
        Connection(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple),
                   endpoint: Endpoint(host: nil, ip: ip, port: 443, transport: .tcp, localPort: 50000),
                   bytesSent: sent, bytesReceived: 1, connectionCount: count,
                   firstSeen: Date(timeIntervalSince1970: first),
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Silent Allow"))
    }

    private func row(_ c: Connection?, id: String, servers: [MonitorRow] = []) -> MonitorRow {
        MonitorRow(.init(id: id, kind: c == nil ? .group : .server, grouping: .apps, title: id, subtitle: nil, app: c?.app,
                   countryCode: nil, verdict: .allowed, location: "", port: 443, portText: "443",
                   sent: c?.bytesSent ?? servers.reduce(0) { $0 + $1.sent },
                   received: c?.bytesReceived ?? servers.reduce(0) { $0 + $1.received },
                   lastSeen: c?.lastSeen ?? .distantPast, isLive: false, isIncoming: false,
                   childCount: servers.count, servers: servers, shared: c.map(SharedConnection.init)))
    }

    @Test("a server row reads the extra columns from its connection")
    func serverValues() {
        let r = row(connection("192.0.2.1", count: 3, sent: 10, first: 100), id: "a")

        #expect(r.address == "192.0.2.1")
        #expect(r.protocolName == "TCP")
        #expect(r.directionName == "Outgoing")
        #expect(r.localPort == 50000)
        #expect(r.connections == 3)
        #expect(r.total == 11)
        #expect(r.decidedBy == "Silent Allow")
        #expect(r.path == "/usr/bin/curl")
    }

    @Test("the monitor and the log show the direction in the tag the rules use")
    func directionTag() throws {
        let model = AppModel(store: try Store(location: .memory))
        let monitor = try #require(MonitorColumns(model: model, firstColumnTitle: "", now: Date()).all.first { $0.id == "direction" })
        let log = try #require(LogColumns(model: model).all.first { $0.id == "direction" })
        for (direction, expected) in [(TrafficDirection.outgoing, DirectionMatcher.outgoing), (.incoming, .incoming)] {
            var c = connection("192.0.2.1", count: 1, sent: 1, first: 100)
            c.direction = direction
            #expect(monitor.content(row(c, id: "a")) == .direction(expected))
            #expect(log.content(LogRow(id: 1, entry: LogEntry(c))) == .direction(expected))
        }
        #expect(monitor.content(row(nil, id: "g")).parts.isEmpty, "a group has connections of both")
    }

    @Test("a group row adds up its servers")
    func groupValues() {
        let a = row(connection("192.0.2.1", count: 3, sent: 10, first: 200), id: "a")
        let b = row(connection("192.0.2.2", count: 4, sent: 20, first: 100), id: "b")

        let group = row(nil, id: "g", servers: [a, b])

        #expect(group.connections == 7)
        #expect(group.total == 32)
        #expect(group.firstSeen == Date(timeIntervalSince1970: 100))
        #expect(group.address == "")
    }

    @Test("rows sort by an extra column in both directions")
    func sorting() {
        let a = row(connection("192.0.2.10", count: 1, sent: 10, first: 100), id: "a")
        let b = row(connection("192.0.2.9", count: 5, sent: 20, first: 200), id: "b")

        let byAddress = MonitorRowOrder.sorted([a, b], using: [KeyPathComparator(\MonitorRow.address)])
        let byCount = MonitorRowOrder.sorted([a, b], using: [KeyPathComparator(\MonitorRow.connections, order: .reverse)])

        #expect(byAddress.map(\.id) == ["b", "a"])
        #expect(byCount.map(\.id) == ["b", "a"])
    }

    @Test("a group adds up the rates and names a rule only when all its servers share it")
    func rateAndRule() {
        let rule = UUID(uuidString: "3F2A9C1B-0000-0000-0000-000000000000")!
        var first = connection("192.0.2.1", count: 1, sent: 0, first: 0)
        first.verdict = Verdict(action: .allow, source: .rule(rule), reason: "Rule")
        var a = row(first, id: "a"), b = row(first, id: "b")
        a.rate = RuleRate(up: 10, down: 100)
        b.rate = RuleRate(up: 1, down: 5)
        let other = row(connection("192.0.2.2", count: 1, sent: 0, first: 0), id: "c")

        var shared = row(nil, id: "g", servers: [a, b])
        shared.rate = MonitorRow.sum(shared.servers.map(\.rate))
        let mixed = row(nil, id: "m", servers: [a, other])

        #expect(shared.rate == RuleRate(up: 11, down: 105))
        #expect(shared.totalRate == 116)
        #expect(a.ruleIDText == "3F2A9C1B")
        #expect(shared.ruleIDText == "3F2A9C1B")
        #expect(mixed.ruleIDText == "")
        #expect(other.ruleIDText == "")
    }

    @Test("a second of traffic gives each connection its rate, an idle one takes it away")
    func flowRates() {
        let m = AppModel.preview
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        m.clock = { start }
        let c = connection("192.0.2.1", count: 1, sent: 0, first: 0)
        m.handle(.opened(c))
        m.secondTick(1)

        m.handle(.traffic(id: c.id, bytesSent: 100, bytesReceived: 1000, at: Date()))
        m.secondTick(2)
        let busy = m.flowRates[ConnectionKey.of(c.id)]
        m.secondTick(3)
        let afterOneQuietSecond = m.flowRates[ConnectionKey.of(c.id)]
        m.secondTick(4)
        m.secondTick(5)

        #expect((busy?.down ?? 0) > (busy?.up ?? 0))
        #expect((busy?.up ?? 0) > 0)
        #expect(afterOneQuietSecond != nil)
        #expect(m.flowRates.isEmpty)
    }

    @Test("sorting by rate orders groups and the servers inside them, and the flat list as a whole")
    func rateSorting() async {
        let m = AppModel.preview
        func flow(_ app: String, _ ip: String) -> Connection {
            Connection(app: AppIdentity(name: app, path: "/bin/\(app)", signing: .apple),
                       endpoint: Endpoint(host: nil, ip: ip, port: 443, transport: .tcp),
                       verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: ""))
        }
        let flows = [flow("slow", "192.0.2.1"), flow("fast", "192.0.2.2"), flow("slow", "192.0.2.3")]
        for c in flows { m.handle(.opened(c)) }
        for (c, bytes) in zip(flows, [UInt64(10), 1000, 100]) {
            m.handle(.traffic(id: c.id, bytesSent: 0, bytesReceived: bytes, at: Date()))
        }
        m.secondTick(1)
        let vm = MonitorViewModel()
        vm.sortOrder = [KeyPathComparator(\MonitorRow.totalRate, order: .reverse)]

        vm.start(model: m)
        let groups = vm.groups.map(\.title)
        let inSlow = vm.groups.last?.servers.map(\.address)
        m.monitorGrouping = .flat
        vm.refresh()
        let flat = vm.groups.map(\.address)
        let exported = vm.connectionRows.count
        let grouped = vm.hasGroups
        vm.stop()

        #expect(groups == ["fast", "slow"])
        #expect(inSlow == ["192.0.2.3", "192.0.2.1"])
        #expect(flat == ["192.0.2.2", "192.0.2.3", "192.0.2.1"])
        #expect(exported == 3)
        #expect(!grouped)
    }

    @Test("listening ports sit under their application, in the flat list too, and the toggles hide them")
    func listening() async {
        let m = AppModel.preview
        let app = AppIdentity(name: "node", path: "/bin/node", signing: .apple)
        m.listeningScanner = { [ListeningSocket(app: app, pid: 9, address: "*", port: 80),
                                ListeningSocket(app: app, pid: 9, address: "127.0.0.1", port: 81)] }
        await m.refreshListening()
        let vm = MonitorViewModel()

        vm.start(model: m)
        let group = vm.groups.first
        let empty = vm.emptyReason
        m.updateSettings { $0.monitorHidesLoopback = true }
        m.monitorGrouping = .flat
        vm.refresh()
        let flat = vm.groups.map(\.title)
        let state = vm.groups.first?.stateName
        m.updateSettings { $0.monitorHidesListening = true }
        vm.refresh()
        let hidden = vm.groups.count
        vm.stop()

        #expect(group?.title == "node")
        #expect(group?.childCount == 2)
        #expect(group?.isListeningOnly == true)
        #expect(empty == nil)
        #expect(flat == ["*:80"])
        #expect(state == "Listen")
        #expect(hidden == 0)
    }

    @Test("the Listen state shows only listening ports, also when they are hidden or another grouping is chosen")
    func listenState() async {
        let m = AppModel.preview
        let app = AppIdentity(name: "node", path: "/bin/node", signing: .apple)
        m.listeningScanner = { [ListeningSocket(app: app, pid: 9, address: "*", port: 80)] }
        await m.refreshListening()
        m.updateSettings { $0.monitorHidesListening = true }
        m.monitorGrouping = .domains
        m.monitorFilter.state = .listen
        let vm = MonitorViewModel()

        vm.start(model: m)
        let states = vm.groups.flatMap(\.servers).map(\.stateName)
        m.monitorFilter.direction = .outgoing
        vm.refresh()
        let outgoing = vm.groups.count
        vm.stop()

        #expect(states == ["Listen"])
        #expect(outgoing == 0)
    }
}
