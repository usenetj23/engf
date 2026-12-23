import AppKit
import ENGFCore
import SwiftUI
import Testing
@testable import ENGFUI

@MainActor
@Suite("Chart snapshots") struct ChartShapeSnapshotTests {
    private static let router = LanDevice(ip: "192.168.1.1", mac: "aa:bb:cc:00:00:01", hostname: "Default gateway", source: .gateway)
    private static let devices = [router, LanDevice(ip: "192.168.1.10", mac: "aa:bb:cc:00:00:02", hostname: "Storage", vendor: "Synology"),
                                  LanDevice(ip: "192.168.1.31", mac: "aa:bb:cc:00:00:03", hostname: "iPhone")]

    static func graphInput() -> GraphScene.Input {
        var flows = [T.flow(T.browser, host: "a.example", ip: "203.0.113.8", cc: "DE", country: "Germany", sent: 900_000, recv: 4_000_000, ago: 400),
                     T.flow(T.slack, host: "a.example", ip: "203.0.113.8", cc: "DE", country: "Germany", sent: 100, ago: 400),
                     T.flow(T.slack, host: "b.example", ip: "203.0.113.9", cc: "IE", country: "Ireland", sent: 50, ago: 400),
                     T.flow(T.browser, host: "ads.tracker.example", ip: "203.0.113.4", cc: "IE", country: "Ireland", action: .deny, ago: 400),
                     T.flow(T.slack, host: "192.168.1.10", ip: "192.168.1.10", sent: 7, ago: 400),
                     T.flow(T.slack, host: "ff02::fb", ip: "ff02::fb", sent: 1, ago: 400)]
        flows += (0..<9).map { T.flow(T.browser, host: "cdn\($0).example", ip: "198.51.100.\($0 + 1)", sent: UInt64(1_000 * ($0 + 1)), ago: 400) }
        return .init(data: GraphData(ConnectionSums(flows)), devices: LanDeviceRow.rows(devices: devices, connections: [], networks: [], within: 3_600), router: router,
                     ownAddresses: ["192.168.1.16"], isNarrowed: false)
    }

    static func pingSeries() -> [PingSeries] {
        let targets = [PingTarget(role: .gateway, address: "192.168.1.1"), PingTarget(role: .internet, address: "1.1.1.1"), PingTarget(role: .resolver, address: "9.9.9.9")]
        return targets.enumerated().map { index, target in
            var series = PingSeries(target: target)
            let base = [2.0, 14.0, 21.0][index]
            series.points = (0..<40).map { (second: Int) -> (second: Int, milliseconds: Double?) in
                let wave: Double = 4 * sin(Double(second + index * 5) / 3)
                let value: Double = base + wave + Double(second % 5)
                return (second, second % 13 == 7 && index == 1 ? nil : value)
            }
            return series
        }
    }

    static func timeline() -> [CaptureTimelineChart.Bucket] {
        let start = Date(timeIntervalSinceReferenceDate: 790_000_000)
        return (0..<60).map { (i: Int) -> CaptureTimelineChart.Bucket in
            let wave: Double = 30_000 * sin(Double(i) / 5)
            let step: Double = Double(i % 7) * 9_000
            return CaptureTimelineChart.Bucket(start: start.addingTimeInterval(Double(i) * 0.5), bytes: Int(40_000 + wave + step))
        }
    }

    static let bytes: [CaptureBytesChart.Pair] = [
        .init(key: "192.168.1.16 ↔ 203.0.113.8", value: 4_200_000), .init(key: "192.168.1.16 ↔ 198.51.100.7", value: 1_100_000),
        .init(key: "192.168.1.1 ↔ 192.168.1.16", value: 84_000), .init(key: "192.168.1.16 ↔ 224.0.0.251", value: 3_200),
    ]

    static func globeGroups() -> [GlobeGroup] {
        let places: [(String, String, String, Double, Double, Int)] = [
            ("fra", "Frankfurt", "DE", 50.1, 8.7, 40), ("dub", "Dublin", "IE", 53.3, -6.3, 22), ("par", "Paris", "FR", 48.9, 2.35, 12),
            ("ash", "Ashburn", "US", 39.0, -77.5, 30), ("lag", "Lagos", "NG", 6.5, 3.4, 3), ("cai", "Cairo", "EG", 30.0, 31.2, 5),
        ]
        return places.map { id, city, code, lat, lon, count in
            GlobeGroup(pins: [MapPin(id: id, city: city, country: code, countryCode: code, latitude: lat, longitude: lon, connections: count, denied: id == "lag" ? 3 : 0)],
                       connections: count, denied: id == "lag" ? 3 : 0, bytes: UInt64(count) * 1_000, hasTraffic: true)
        }
    }

    @Test func renderLiveCharts() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let model = T.model()
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            for mode in GraphMode.allCases {
                let scene = GraphScene.make(Self.graphInput(), .init(mode: mode))
                for (tag, selection) in [("", GraphTarget?.none), ("-selected", scene.groups.first.map { GraphTarget.group($0.id) })] {
                    let view = GraphCanvas(scene: scene, selection: .constant(selection), pointer: GraphPointer(), open: { _ in })
                        .environment(model).background(Theme.canvas)
                    try SnapshotTests.render(view, size: CGSize(width: 900, height: 620), appearance: scheme, to: out.appendingPathComponent("chart-graph-\(mode.rawValue)\(tag)-\(name).png"))
                }
            }
            try SnapshotTests.render(PingChart(series: Self.pingSeries()).padding(), size: CGSize(width: 720, height: 300), appearance: scheme,
                                     to: out.appendingPathComponent("chart-ping-\(name).png"))
            try SnapshotTests.render(CaptureTimelineChart(timeline: Self.timeline()).frame(height: 70).padding(), size: CGSize(width: 720, height: 110), appearance: scheme,
                                     to: out.appendingPathComponent("chart-capture-timeline-\(name).png"))
            try SnapshotTests.render(CaptureBytesChart(top: Self.bytes).padding(), size: CGSize(width: 520, height: 230), appearance: scheme,
                                     to: out.appendingPathComponent("chart-capture-bytes-\(name).png"))
            let stage = GlobeStage()
            var camera = GlobeCamera()
            camera.longitude = 5; camera.latitude = 35; camera.zoom = 1.6
            stage.set(camera)
            let globe = GlobeLabels(stage: stage, groups: Self.globeGroups(), home: GeoPoint(longitude: 13.4, latitude: 52.5), selection: MapSelection())
                .background(Theme.cardBackground)
            try SnapshotTests.render(globe, size: CGSize(width: 720, height: 480), appearance: scheme, to: out.appendingPathComponent("chart-globe-labels-\(name).png"))
        }
    }
}
