import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Network Monitor row cap") struct MonitorRowCapTests {
    private func model(servers: Int) -> AppModel {
        let m = T.model()
        m.monitorRange = .h24
        for i in 0..<servers { m.handle(.opened(T.flow(T.browser, host: "s\(i).site.example", ip: "198.51.\(i / 250).\(i % 250)", ago: 30))) }
        m.refreshConnections()
        return m
    }

    @Test func theTableListsTheFirstServersOfALargeGroupButEverythingElseSeesAll() throws {
        let m = model(servers: 250)
        let vm = MonitorViewModel()
        vm.clockInterval = .seconds(3600)
        vm.start(model: m)
        defer { vm.stop() }
        let shown = try #require(vm.tableGroups.first { $0.title == "Browser" })
        let all = try #require(vm.groups.first { $0.title == "Browser" })
        #expect(shown.servers.count == MonitorViewModel.shownServersPerGroup)
        #expect(shown.childCount == all.childCount && all.servers.count > MonitorViewModel.shownServersPerGroup)
        #expect(shown.servers.map(\.id) == Array(all.servers.prefix(MonitorViewModel.shownServersPerGroup)).map(\.id))
        #expect(vm.rowsByID[all.id]?.servers.count == all.servers.count)
        #expect(vm.connectionRows.count == m.connections.count)
    }

    @Test func theFlatListIsCut() {
        let m = model(servers: 1_050)
        m.monitorGrouping = .flat
        let vm = MonitorViewModel()
        vm.clockInterval = .seconds(3600)
        vm.start(model: m)
        defer { vm.stop() }
        #expect(vm.tableGroups.count == MonitorViewModel.shownFlatRows)
        #expect(vm.groups.count > MonitorViewModel.shownFlatRows)
    }

    @Test func aRevealedRowPastTheCapIsListed() throws {
        let m = model(servers: 250)
        let vm = MonitorViewModel()
        vm.clockInterval = .seconds(3600)
        vm.start(model: m)
        defer { vm.stop() }
        let all = try #require(vm.groups.first { $0.title == "Browser" })
        let last = try #require(all.servers.last).id
        vm.reveal(last)
        let shown = try #require(vm.tableGroups.first { $0.id == all.id })
        #expect(shown.servers.contains { $0.id == last } && m.monitorExpanded.contains(all.id))
        vm.refresh()
        #expect(try #require(vm.tableGroups.first { $0.id == all.id }).servers.contains { $0.id == last })

        let flat = (0..<1_005).map { Self.row("r\($0)", servers: 0) }
        #expect(MonitorViewModel.capped(flat, grouping: .flat, keeping: "r1004").last?.id == "r1004")
        #expect(MonitorViewModel.capped(flat, grouping: .flat, keeping: "r3").count == MonitorViewModel.shownFlatRows)
    }

    @Test func collapseAllIsOfferedWhenNothingMoreOpens() {
        let groups = [Self.row("a", servers: 600), Self.row("b", servers: 600), Self.row("c", servers: 10)]
        #expect(!MonitorViewModel.offersCollapseAll(groups, open: []))
        #expect(MonitorViewModel.offersCollapseAll(groups, open: ["a"]))
        #expect(!MonitorViewModel.offersCollapseAll(groups, open: ["c"]))
        #expect(MonitorViewModel.offersCollapseAll(groups, open: ["a", "b", "c"]))
    }

    private static func row(_ id: String, servers: Int) -> MonitorRow {
        var g = MonitorRow(id: id, kind: servers > 0 ? .group : .server, grouping: .apps, title: id, subtitle: nil, app: nil, countryCode: nil,
                           verdict: .allowed, location: "", port: 0, portText: "", sent: 0, received: 0, lastSeen: .distantPast,
                           isLive: false, isIncoming: false, childCount: servers, connection: nil)
        g.servers = (0..<servers).map { i in
            MonitorRow(id: "\(id)-\(i)", kind: .server, grouping: .apps, title: "", subtitle: nil, app: nil, countryCode: nil,
                       verdict: .allowed, location: "", port: 0, portText: "", sent: 0, received: 0, lastSeen: .distantPast,
                       isLive: false, isIncoming: false, childCount: 0, connection: nil)
        }
        return g
    }

    @Test func expandAllStopsAtTheRowBudget() {
        func group(_ id: String, servers: Int) -> MonitorRow {
            var g = MonitorRow(id: id, kind: .group, grouping: .apps, title: id, subtitle: nil, app: nil, countryCode: nil,
                               verdict: .allowed, location: "", port: 0, portText: "", sent: 0, received: 0, lastSeen: .distantPast,
                               isLive: false, isIncoming: false, childCount: servers, connection: nil)
            g.servers = (0..<servers).map { i in
                MonitorRow(id: "\(id)-\(i)", kind: .server, grouping: .apps, title: "", subtitle: nil, app: nil, countryCode: nil,
                           verdict: .allowed, location: "", port: 0, portText: "", sent: 0, received: 0, lastSeen: .distantPast,
                           isLive: false, isIncoming: false, childCount: 0, connection: nil)
            }
            return g
        }
        let groups = [group("a", servers: 200), group("b", servers: 200), group("c", servers: 200),
                      group("d", servers: 200), group("e", servers: 150), group("f", servers: 200), group("g", servers: 10)]
        #expect(MonitorViewModel.groupsToOpen(groups, alreadyOpen: []) == ["a", "b", "c", "d", "e"])
        #expect(MonitorViewModel.groupsToOpen(groups, alreadyOpen: ["a", "b", "c", "d"]) == ["e"])
    }
}
