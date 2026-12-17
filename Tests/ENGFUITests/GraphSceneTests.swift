import ENGFCore
import Foundation
import Testing
@testable import ENGFUI

@MainActor @Suite("Traffic graph scenes") struct GraphSceneTests {
    private static let router = LanDevice(ip: "192.168.1.1", mac: "aa:bb:cc:00:00:01", hostname: "Default gateway", source: .gateway)
    private static let devices = [router, LanDevice(ip: "192.168.1.10", mac: "aa:bb:cc:00:00:02", hostname: "Storage", vendor: "Synology"),
                                  LanDevice(ip: "192.168.1.31", mac: "aa:bb:cc:00:00:03", hostname: "iPhone")]

    private static func input(narrowed: Bool = false) -> GraphScene.Input {
        let flows = [T.flow(T.browser, host: "a.example", ip: "203.0.113.8", cc: "DE", country: "Germany", sent: 900),
                     T.flow(T.slack, host: "a.example", ip: "203.0.113.8", cc: "DE", country: "Germany", sent: 100),
                     T.flow(T.slack, host: "b.example", ip: "203.0.113.9", cc: "IE", country: "Ireland", sent: 50),
                     T.flow(T.slack, host: "192.168.1.10", ip: "192.168.1.10", sent: 7),
                     T.flow(T.slack, host: "ff02::fb", ip: "ff02::fb", sent: 1)]
        return .init(data: GraphData(ConnectionSums(flows)), devices: LanDeviceRow.rows(devices: devices, connections: [], networks: [], within: 3_600), router: router,
                     ownAddresses: ["192.168.1.16"], isNarrowed: narrowed)
    }

    private func titles(_ scene: GraphScene) -> [String: [String]] {
        Dictionary(uniqueKeysWithValues: scene.groups.map { ($0.title, $0.nodes.map(\.title)) })
    }

    @Test func theLocalNetworkStandsAroundItsRouter() {
        let scene = GraphScene.make(Self.input(), .init(mode: .lan))
        #expect(scene.center.subtitle == "192.168.1.1")
        #expect(titles(scene) == ["": ["Internet"], "Computers": ["This Mac"], "NAS and Servers": ["Storage"], "Phones and Tablets": ["iPhone"], "Multicast": ["ff02::fb"]])
        #expect(titles(GraphScene.make(Self.input(narrowed: true), .init(mode: .lan))) == ["": ["Internet"], "NAS and Servers": ["Storage"], "Multicast": ["ff02::fb"]])
    }

    @Test func namesLeadingToOneLocalAddressAreOneNode() throws {
        let data = GraphData(ConnectionSums((0..<50).map { T.flow(T.slack, host: "ads\($0).example", ip: "10.255.255.1", sent: 2) }))
        let groups = GraphScene.make(.init(data: data), .init(mode: .lan)).groups
        #expect(groups.first { $0.title == "Other" }?.nodes.map(\.title) == ["10.255.255.1"])
        #expect(try #require(data.node(address: "10.255.255.1")).bytes == 100)
        #expect(data.node(address: "10.0.0.1") == nil)
    }

    @Test func hostsAreGroupedWithTheTrafficOfTheirGroup() {
        let byApp = GraphScene.make(Self.input(), .init(mode: .wan))
        #expect(titles(byApp) == [T.browser.name: ["a.example"], T.slack.name: ["a.example", "b.example"]])
        #expect(byApp.groups.first { $0.title == T.slack.name }?.nodes.map(\.share.bytes) == [100, 50])
        #expect(titles(GraphScene.make(Self.input(), .init(mode: .wan, grouping: .country))) == ["Germany": ["a.example"], "Ireland": ["b.example"]])
    }

    @Test func aStepLeavesOnlyItsPartAndGroupsByAnother() {
        let germany = GraphFocus.group("country:DE", title: "Germany")
        let scene = GraphScene.make(Self.input(), .init(mode: .all, grouping: .country, path: [germany]))
        #expect(titles(scene) == [T.browser.name: ["a.example"], T.slack.name: ["a.example"]])
        let slack = GraphFocus.group("app:\(T.slack.id)", title: T.slack.name)
        #expect(titles(GraphScene.make(Self.input(), .init(mode: .wan, path: [slack]))) == ["Germany": ["a.example"], "Ireland": ["b.example"]])
        let devices = GraphFocus.group("device:servers", title: "NAS and Servers")
        #expect(titles(GraphScene.make(Self.input(), .init(mode: .all, path: [devices]))) == ["NAS and Servers": ["Storage"]])
        let host = GraphFocus.host("a.example", title: "a.example")
        #expect(titles(GraphScene.make(Self.input(), .init(mode: .all, path: [host]))) == [T.browser.name: ["a.example"], T.slack.name: ["a.example"]])
    }

    @Test func whatHasNoRoomIsFoldedAndCanBeOpened() throws {
        let flows: [Connection] = (0..<30).flatMap { app in
            (0..<9).map { T.flow(AppIdentity(name: "App \(app)", path: "/a\(app)", signing: .apple), host: "h\($0).example", ip: "203.0.113.\($0 + 1)", sent: UInt64(app * 10 + $0)) }
        }
        let input = GraphScene.Input(data: GraphData(ConnectionSums(flows)))
        let scene = GraphScene.make(input, .init(mode: .wan))
        let rest = try #require(scene.groups.last)
        #expect(rest.title == "21 more applications" && scene.groups.count == 10)
        #expect(scene.groups[0].nodes.last?.title == "+4 more")
        guard case .more(let focus) = rest.nodes[0].target else { Issue.record("not folded"); return }
        let next = GraphScene.make(input, .init(mode: .wan, path: [focus]))
        #expect(Set(next.groups.map(\.id)).isDisjoint(with: scene.groups.dropLast().map(\.id)))
    }

    @Test func aPointFindsItsNodeThenItsGroup() throws {
        let scene = GraphScene.make(Self.input(), .init(mode: .wan))
        let geometry = GraphGeometry(scene, size: CGSize(width: 1_000, height: 700))
        for node in geometry.nodes {
            #expect(geometry.target(at: node.at, zoom: 1) == node.node.target)
            #expect(CGRect(x: 0, y: 0, width: 1_000, height: 700).contains(node.at))
        }
        let hub = try #require(geometry.groups[0].hub)
        #expect(geometry.target(at: hub, zoom: 1) == .group(geometry.groups[0].group.id))
        #expect(geometry.target(at: geometry.center, zoom: 1) == nil)
    }
}
