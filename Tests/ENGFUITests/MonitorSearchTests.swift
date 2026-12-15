import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Network Monitor search") struct MonitorSearchTests {
    private func monitor(_ m: AppModel) -> MonitorViewModel {
        let vm = MonitorViewModel()
        vm.clockInterval = .seconds(3600)
        vm.start(model: m)
        return vm
    }

    @Test func aTermStillBeingTypedDoesNotRebuild() {
        let m = T.model()
        m.monitorRange = .h24
        let vm = monitor(m)
        defer { vm.stop() }
        vm.searchDelay = .zero
        let before = vm.rebuildCount
        for text in ["app:", "-", "app: ", " "] { m.searchText = text; vm.searchChanged(text) }
        #expect(vm.rebuildCount == before)
        m.searchText = "app:slack"; vm.searchChanged(m.searchText)
        #expect(vm.rebuildCount == before + 1)
        #expect(vm.groups.map(\.title) == ["Slack"])
    }

    @Test func typingWaitsForAPause() async throws {
        let m = T.model()
        m.monitorRange = .h24
        let vm = monitor(m)
        defer { vm.stop() }
        vm.searchDelay = .milliseconds(50)
        let before = vm.rebuildCount
        for text in ["s", "sl", "sla", "slac", "slack"] { m.searchText = text; vm.searchChanged(text) }
        #expect(vm.rebuildCount == before)
        for _ in 0..<100 where vm.rebuildCount == before { try await Task.sleep(for: .milliseconds(10)) }
        #expect(vm.rebuildCount == before + 1)
        #expect(vm.groups.map(\.title) == ["Slack"])
        let typed = vm.rebuildCount
        m.searchText = ""; vm.searchChanged("")
        #expect(vm.rebuildCount == typed)
        for _ in 0..<100 where vm.rebuildCount == typed { try await Task.sleep(for: .milliseconds(10)) }
        #expect(vm.groups.count > 1)
    }

    @Test func aSearchOpensGroupsOnlyWhenItFoundFewServers() {
        let m = T.model()
        m.monitorRange = .h24
        for i in 0..<250 { m.handle(.opened(T.flow(T.browser, host: "s\(i).site.example", ip: "198.51.100.\(i)", ago: 30))) }
        m.refreshConnections()
        let vm = monitor(m)
        defer { vm.stop() }
        vm.searchDelay = .zero
        m.monitorExpanded = []
        vm.searchChanged("site.example")
        #expect(m.monitorExpanded.isEmpty)
        vm.searchChanged("app:slack")
        #expect(!m.monitorExpanded.isEmpty)
    }

    @Test func listeningPortsFollowWordsAppAndPort() {
        let socket = ListeningSocket(app: T.slack, pid: 1, address: "127.0.0.1", port: 8080)
        #expect(MonitorViewModel.listeningSocket(socket, matches: .parse("")))
        #expect(MonitorViewModel.listeningSocket(socket, matches: .parse("slack")))
        #expect(MonitorViewModel.listeningSocket(socket, matches: .parse("app:slack port:8080")))
        #expect(!MonitorViewModel.listeningSocket(socket, matches: .parse("-app:slack")))
        #expect(!MonitorViewModel.listeningSocket(socket, matches: .parse("verdict:deny")))
    }

    @Test func groupsASearchOpenedCloseWhenItChanges() {
        let m = T.model()
        m.monitorRange = .h24
        let vm = monitor(m)
        defer { vm.stop() }
        vm.searchDelay = .zero
        let browser = try! #require(vm.groups.first { $0.title == "Browser" }).id
        vm.setExpanded(browser, true)
        m.monitorExpanded.subtract(vm.groups.map(\.id).filter { $0 != browser })
        vm.searchChanged("app:slack")
        let slack = try! #require(vm.groups.first { $0.title == "Slack" }).id
        #expect(m.monitorExpanded.contains(slack))
        vm.searchChanged("")
        #expect(!m.monitorExpanded.contains(slack))
        #expect(m.monitorExpanded.contains(browser))
    }

    @Test func tabTakesTheFirstSuggestion() {
        let m = T.model()
        m.monitorRange = .h24
        m.searchText = "ap"
        #expect(m.acceptFirstMonitorSearchCompletion())
        #expect(m.searchText == "app:")
        m.searchText = "slack "
        #expect(!m.acceptFirstMonitorSearchCompletion())
    }

    @Test func suggestedValuesAreKeptOnceEachNewestFirst() {
        let m = T.model()
        m.monitorRange = .h24
        for i in 0..<300 { m.handle(.opened(T.flow(T.browser, host: "s\(i % 3).site.example", ip: "198.51.\(i / 250).\(i % 250)", ago: 30))) }
        m.refreshConnections()
        m.searchText = "host:s"
        let first = m.monitorSearchCompletions()
        let cached = m.searchValueCache?.values.map(\.value) ?? []
        #expect(cached.count == Set(cached.map { $0.lowercased() }).count)
        #expect(cached.count == 7 && cached.filter { $0.hasPrefix("s") }.count == 3)
        m.searchText = "host:s1"
        #expect(m.monitorSearchCompletions().map(\.label) == ["host:s1.site.example"])
        #expect(first.count >= 3)
    }

    @Test func groupsASearchOpenedCloseAfterTheScreenWasBuiltAgain() throws {
        let m = T.model()
        m.monitorRange = .h24
        let first = monitor(m)
        first.searchDelay = .zero
        m.searchText = "app:slack"; first.searchChanged(m.searchText)
        let slack = try #require(first.groups.first { $0.title == "Slack" }).id
        #expect(m.monitorExpanded.contains(slack))
        first.stop()
        let again = monitor(m)
        defer { again.stop() }
        again.searchDelay = .zero
        m.searchText = ""; again.searchChanged("")
        #expect(!m.monitorExpanded.contains(slack))
    }
}
