import Foundation
import Observation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Kept Traffic and Map data") struct ScreenDataCacheTests {
    private final class Flag: @unchecked Sendable { var isSet = false }

    private static func model() -> AppModel {
        let m = T.model()
        m.handle(.opened(T.flow(T.browser, host: "old.example", ip: "203.0.113.8", cc: "DE", country: "Germany", city: "Berlin", port: 8443, sent: 40, ago: 7_200)))
        var bare = T.flow(T.slack, host: "", ip: "203.0.113.9", sent: 70)
        bare.endpoint.host = nil
        m.handle(.opened(bare))
        let safari = AppIdentity(name: "Safari", bundleID: "com.apple.Safari", path: "/Applications/Safari.app", signing: .apple)
        m.handle(.opened(T.flow(safari, host: "www.page.example", ip: "203.0.113.10", sent: 30)))
        m.refreshConnections()
        return m
    }

    @Test func aValueIsWorkedOutOncePerKey() {
        let kept = Remembered<Int, Int>()
        var calls = 0
        for key in [1, 1, 2, 2, 1] {
            let value = kept.value(for: key) { calls += 1; return key * 10 }
            #expect(value == key * 10)
        }
        #expect(calls == 3 && kept.builds == 3)
    }

    private func nodes(_ data: GraphData) -> [TrafficGraphNode] { data.hosts.keys.sorted().compactMap(data.node(host:)) }

    @Test func trafficFollowsEveryInput() {
        let m = Self.model(), cache = TrafficDetailsCache()
        var range = TrafficRange.h24, appID: String?, search = ""
        func shown(_ c: TrafficDetailsCache) -> (TrafficDetails, [TrafficGraphNode]) {
            (c.details(m, range: range, appID: appID, search: search), nodes(c.graphData(m, range: range, appID: appID, search: search)))
        }
        var before = shown(cache)
        #expect(!before.0.ports.isEmpty && !before.0.browsers.isEmpty && !before.1.isEmpty && before.0.narrowedReport == nil)

        func check(_ name: String, _ change: () -> Void) {
            change()
            let now = shown(cache), builds = cache.builds
            #expect(now != before, "\(name) changes what is shown")
            #expect(now == shown(TrafficDetailsCache()), "\(name) leaves nothing stale")
            _ = shown(cache)
            #expect(cache.builds == builds, "drawing again after \(name) works nothing out")
            before = now
        }
        check("the range") { range = .h1 }
        check("the range back") { range = .h24 }
        check("the application") { appID = T.slack.id }
        check("no application") { appID = nil }
        check("a new connection") {
            m.handle(.opened(T.flow(T.browser, host: "new.example", ip: "203.0.113.20", port: 8080, sent: 5)))
            m.refreshConnections()
        }
        check("traffic of a connection") {
            m.handle(.traffic(id: m.connections[0].id, bytesSent: 90_000, bytesReceived: 12, at: Date()))
            m.refreshConnections()
        }
        check("the search") { search = "network:internet app:slack" }
        #expect(before.0.narrowedReport != nil)
        check("no search") { search = "" }
        check("the shared filter") { m.monitorFilter.transports = [.udp] }
        check("no shared filter") { m.monitorFilter = MonitorFilter() }
        check("a resolved name") { m.resolvedHosts["203.0.113.9"] = "named.example" }
        check("the filter's period") { m.viewScope.period = .h1 }
        check("the filter's application") { m.viewScope = ViewScope(app: .init(id: T.browser.id, name: "Browser")) }
        check("the filter's country") { m.viewScope = ViewScope(country: .init(code: "DE", name: "Germany")) }
        #expect(before.0.narrowedReport?.countries.first?.countryCode == "DE")
        check("locations turned off") { m.updateSettings(by: .user) { $0.showLocations = false } }
        check("no filter") { m.clearViewScope() }
        check("the history cleared") { m.clearHistory() }
        #expect(before.0.ports.isEmpty && before.1.isEmpty)
    }

    @Test func theMapFollowsEveryInput() {
        let m = Self.model(), cache = MapDataCache()
        var filter = MapFilter(), selection = MapSelection(countryCode: "DE")
        @MainActor struct Shown: @MainActor Equatable { var places: MapDataCache.Places, rows: [Connection], apps: [AppIdentity] }
        func shown(_ c: MapDataCache) -> Shown {
            Shown(places: c.places(m, filter: filter),
                  rows: c.rows(m, filter: filter, selection: selection), apps: c.locatedApps(m))
        }
        var before = shown(cache)
        #expect(before.places.hasLocations && before.rows.count == 2 && before.apps.count == 3)

        func check(_ name: String, _ change: () -> Void) {
            change()
            let now = shown(cache), builds = cache.builds
            #expect(now != before, "\(name) changes what is shown")
            #expect(now == shown(MapDataCache()), "\(name) leaves nothing stale")
            _ = shown(cache)
            #expect(cache.builds == builds, "drawing again after \(name) works nothing out")
            before = now
        }
        check("the range") { filter.range = .h1 }
        check("the range back") { filter.range = .h24 }
        check("the search") { filter.search = "app:slack" }
        check("no search") { filter.search = "" }
        check("the shared filter") { m.monitorFilter.decision = .denied }
        check("no shared filter") { m.monitorFilter = MonitorFilter() }
        check("the city") { selection.cityID = before.rows.first { $0.endpoint.geo?.city == "Berlin" }?.endpoint.geo?.id }
        check("the country") { selection = MapSelection(countryCode: "IE") }
        check("a new connection") {
            let tool = AppIdentity(name: "tool", path: "/usr/local/bin/tool", signing: CodeSigning(kind: .unsigned))
            m.handle(.opened(T.flow(tool, host: "new.example", ip: "203.0.113.20", cc: "IE", country: "Ireland", city: "Cork")))
            m.refreshConnections()
        }
        #expect(before.apps.count == 4 && before.rows.count == 2)
        check("the filter's period") { m.viewScope.period = .h1 }
        check("the filter's application") { m.viewScope = ViewScope(app: .init(id: T.browser.id, name: "Browser")) }
        check("the filter's country") { m.viewScope = ViewScope(country: .init(code: "DE", name: "Germany")) }
        check("locations turned off") { m.updateSettings(by: .user) { $0.showLocations = false } }
        #expect(!before.places.hasLocations && before.apps.isEmpty)
        check("locations and no filter") { m.updateSettings(by: .user) { $0.showLocations = true }; m.clearViewScope() }
        check("the history cleared") { m.clearHistory() }
        #expect(before.places == MapDataCache.Places() && before.rows.isEmpty)
    }

    @Test func aKeptValueStillFollowsTheConnections() {
        let m = Self.model(), traffic = TrafficDetailsCache(), map = MapDataCache()
        let reads: [() -> Void] = [
            { _ = traffic.details(m, range: .h24, appID: nil) }, { _ = traffic.graphData(m, range: .h24, appID: nil) },
            { _ = map.places(m, filter: MapFilter()) }, { _ = map.locatedApps(m) },
            { _ = map.rows(m, filter: MapFilter(), selection: MapSelection(countryCode: "DE")) },
        ]
        reads.forEach { $0() }
        let builds = (traffic.builds, map.builds)
        let flags = reads.map { read in
            let flag = Flag()
            withObservationTracking(read) { flag.isSet = true }
            return flag
        }
        #expect((traffic.builds, map.builds) == builds)
        m.handle(.opened(T.flow(T.browser, host: "new.example", ip: "203.0.113.20")))
        m.refreshConnections()
        #expect(flags.allSatisfy { $0.isSet })
    }
}
