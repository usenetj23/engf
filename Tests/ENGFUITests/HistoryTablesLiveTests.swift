import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("History tables under load") @MainActor struct HistoryTablesLiveTests {
    private typealias Load = MonitorLiveLoadTests

    @Test func live() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let db = env["ENGF_SNAPSHOT_DB"], let name = env["ENGF_HISTORY_LIVE"] else { return }
        _ = NSApplication.shared
        let store = try Store(location: .file(URL(fileURLWithPath: db)))
        let model = AppModel(store: store, evaluator: CachedRuleEvaluator())
        await model.load()
        model.trackerCatalog = TrackerModelTests.catalog
        let connections = model.connections
        model.dnsLogReader = { @Sendable in
            let now = Date()
            return DNSLogSnapshot(entries: (0..<4_000).map { index in
                let c = connections[index % connections.count]
                return DNSQueryRecord(time: now.addingTimeInterval(Double(index - 4_000)), name: c.endpoint.displayHost, type: "A", application: c.app.name, result: .answered, resolver: "resolver", milliseconds: index % 90)
            }, resolvers: [DNSResolverCount(resolver: "resolver", answered: 4_000, failed: 2, totalMilliseconds: 80_000)])
        }
        var scope = LogScope()
        scope.range = .all
        let root: AnyView = switch name {
        case "log": AnyView(ConnectionLogTable(scope: .constant(scope)))
        case "events": AnyView(LogEventsView(category: .all, scope: .constant(scope)))
        case "dns": AnyView(DNSLogView(search: "", refresh: 0))
        case "applications": AnyView(ApplicationsScreen())
        case "trackers": AnyView(TrackersScreen())
        case "monitor": AnyView(NetworkMonitorScreen())
        case "rules": AnyView(RulesScreen())
        case "alerts": AnyView(AlertsScreen())
        case "detections": AnyView(DetectionsScreen())
        case "incidents": AnyView(IncidentsScreen())
        case "lan": AnyView(LanDevicesView())
        case "services": AnyView(LocalServicesScreen(pane: .ai))
        case "statistics": AnyView(StatisticsView())
        case "blocklists": AnyView(BlocklistsScreen())
        case "map": AnyView(MapScreen())
        case "traffic": AnyView(TrafficScreen())
        case "profiles": AnyView(ProfilesScreen())
        case "sockets": AnyView(LocalServicesScreen(pane: .sockets))
        case "listening": AnyView(LocalServicesScreen(pane: .listening))
        case "idle": AnyView(Text(name))
        default: fatalError("No screen \(name)")
        }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1_400, height: 900), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let host = NSHostingController(rootView: NavigationStack { root }.environment(model))
        host.sceneBridgingOptions = [.toolbars, .title]
        if let look = env["ENGF_LIVE_LOOK"] { window.appearance = NSAppearance(named: look == "light" ? .aqua : .darkAqua) }
        window.contentViewController = host
        window.setContentSize(NSSize(width: 1_400, height: 900))
        let before = Load.memory()
        window.orderFront(nil)
        defer { window.orderOut(nil) }
        var longest = 0.0
        let opened = Date().addingTimeInterval(4)
        while Date() < opened {
            let start = ContinuousClock.now
            autoreleasepool { _ = RunLoop.current.run(mode: .default, before: Date()) }
            longest = max(longest, (ContinuousClock.now - start) / .milliseconds(1))
            try await Task.sleep(for: .milliseconds(1))
        }
        print("HISTORY \(name) toolbar items: \(window.toolbar?.items.count ?? 0)")
        print(String(format: "HISTORY %@ opening: longest stall %.0f ms, memory +%d MB", name, longest, Load.memory() - before))
        if let path = env["ENGF_LIVE_PICTURE"], let view = window.contentView, let image = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: image)
            try image.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
        Load.scroll(window, name: "\(name) first")
        Load.scroll(window, name: "\(name) again")
        let newest = try await store.logEntries(LogQuery(), since: .distantPast, limit: 5)
        let cpu = Load.cpu(), seconds = env["ENGF_LIVE_SECONDS"].flatMap(Int.init) ?? 15
        for second in 0..<seconds {
            if second % 30 == 29 { print("HISTORY \(name) memory after \(second + 1) s: \(Load.memory()) MB") }
            if name == "log" || name == "events" {
                try await store.append(log: newest.map { var entry = $0; entry.at = Date(); return entry })
                model.logRevision &+= 1
            } else if name != "dns" {
                for c in connections.prefix(40) { model.handle(.traffic(id: c.id, bytesSent: 500, bytesReceived: 9_000, at: Date())) }
                model.secondTick(1)
            }
            let end = Date().addingTimeInterval(1)
            while Date() < end {
                autoreleasepool { _ = RunLoop.current.run(mode: .default, before: Date()) }
                try await Task.sleep(for: .milliseconds(10))
            }
        }
        print(String(format: "HISTORY %@ following: cpu %.1f%%, memory %d MB", name, (Load.cpu() - cpu) / Double(seconds) * 100, Load.memory()))
        if name == "applications" {
            let start = ContinuousClock.now
            for _ in 0..<10 { _ = model.applications() }
            print(String(format: "HISTORY applications() alone %.1f ms", (ContinuousClock.now - start) / .milliseconds(10)))
        }
    }
}
