import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Monitor groups") struct MonitorGroupsTests {
    private let places = [GeoLocation(city: "Paris", country: "France", countryCode: "FR", latitude: 48, longitude: 2),
                          GeoLocation(city: "Lyon", country: "France", countryCode: "FR", latitude: 45, longitude: 4),
                          GeoLocation(city: "", country: "Germany", countryCode: "DE", latitude: 51, longitude: 10), .local, nil]

    private func model() throws -> AppModel {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        model.monitorRange = .h24
        var random = SystemRandomNumberGenerator()
        for i in 0..<400 {
            let app = ["One", "Two", "Three"].map { AppIdentity(name: $0, bundleID: "com.example.\($0)", path: "/Applications/\($0).app", signing: .apple) }[i % 3]
            var c: Connection = T.flow(app, host: "h\(i % 40).site\(i % 7).example", ip: "203.0.113.\(i % 250)", sent: .random(in: 0..<9), ago: .random(in: 1..<600))
            c.endpoint.geo = places.randomElement(using: &random)!
            c.endpoint.port = [443, 80, 53].randomElement(using: &random)!
            c.direction = i % 5 == 0 ? .incoming : .outgoing
            c.isLive = i % 11 == 0
            if i % 3 == 0 { c.verdict = Verdict(action: .deny, source: .modeDefault(.silentDeny), reason: "Silent Deny") }
            model.flows[c.id] = c
        }
        model.rebuildConnections()
        return model
    }

    @Test(arguments: ConnectionGrouping.allCases) func groupsEqualAPlainCalculation(_ grouping: ConnectionGrouping) throws {
        let model = try model()
        model.settings.showLocations = true
        model.monitorGrouping = grouping
        let vm = MonitorViewModel()
        vm.start(model: model)
        defer { vm.stop() }
        guard grouping != .flat else {
            #expect(Set(vm.groups.map(\.id)) == Set(model.connections.map(\.id)) && vm.groups.map(\.lastSeen) == model.connections.map(\.lastSeen))
            return
        }
        let expected = Dictionary(uniqueKeysWithValues: model.connectionGroups(by: grouping, range: .h24).map { ($0.id, $0) })
        #expect(vm.groups.count == expected.count)
        for group in vm.groups {
            let same = try #require(expected[group.id])
            #expect(group.servers.map(\.lastSeen) == same.connections.map(\.lastSeen).sorted(by: >))
            #expect(Set(group.servers.map(\.id)) == Set(same.connections.map(\.id)) && group.childCount == same.connections.count)
            #expect(group.sent == same.bytesSent && group.received == same.bytesReceived && group.lastSeen == same.lastSeen && group.isLive == same.isLive)
            #expect(group.verdict == same.verdict && group.app == same.app && group.countryCode == same.countryCode)
            #expect(group.location == same.locationSummary)
            if grouping != .countries { #expect(group.title == same.title) }
            var counts: [String: Int] = [:]
            for c in same.connections { if let geo = c.endpoint.geo, !geo.isLocal { counts[geo.countryCode, default: 0] += 1 } }
            #expect(group.countryCodes == counts.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.map(\.key))
        }
    }

    @Test func everyKindOfColumnSortsAsItsComparatorSays() throws {
        let model = try model()
        model.monitorGrouping = .flat
        let vm = MonitorViewModel()
        vm.start(model: model)
        defer { vm.stop() }
        let orders: [[KeyPathComparator<MonitorRow>]] = [
            [.init(\.title)], [.init(\.title, order: .reverse)], [.init(\.sent, order: .reverse)], [.init(\.port)], [.init(\.location)], [.init(\.ruleRank, order: .reverse)],
            [.init(\.port), .init(\.title, order: .reverse)], [.init(\.childCount)],
        ]
        for order in orders {
            vm.sortOrder = order
            vm.refresh()
            let rows = vm.groups
            #expect(rows.count == 400 && zip(rows, rows.dropFirst()).allSatisfy { order.compare($0, $1) != .orderedDescending })
            vm.refresh()
            #expect(vm.groups.map(\.id) == rows.map(\.id))
        }
    }

    @Test func changingACopyLeavesTheRowAsItWas() {
        let row = MonitorRow(.init(id: "a", kind: .group, grouping: .apps, title: "A", subtitle: nil, app: nil, countryCode: nil, verdict: .allowed, location: "", port: 0,
                                   portText: "", sent: 0, received: 0, lastSeen: .distantPast, isLive: false, isIncoming: false, childCount: 0))
        var copy = row
        copy.title = "B"
        #expect(row.title == "A" && copy.title == "B")
    }
}
