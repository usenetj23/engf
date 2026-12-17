import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Network Monitor under load") @MainActor struct MonitorLiveLoadTests {
    @Test func live() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let db = env["ENGF_SNAPSHOT_DB"], let seconds = env["ENGF_LIVE_SECONDS"].flatMap(Int.init) else { return }
        _ = NSApplication.shared
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        model.monitorRange = env["ENGF_LIVE_RANGE"].flatMap(TrafficRange.init(rawValue:)) ?? .h1
        model.monitorGrouping = env["ENGF_LIVE_GROUPING"].flatMap(ConnectionGrouping.init(rawValue:)) ?? .countries
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1_400, height: 900), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: NavigationStack { NetworkMonitorScreen() }.environment(model))
        window.orderFront(nil)
        defer { window.orderOut(nil) }
        let moving = Array(model.connections.prefix(40))
        print("LIVE connections=\(model.connections.count) moving=\(moving.count)")
        Self.spin(5)
        if env["ENGF_LIVE_EXPANDED"] != nil, let vm = Optional(model.connections) { model.monitorExpanded = Set(vm.map { "countries:" + ($0.endpoint.geo?.countryCode ?? "??") }) ; Self.spin(5) }
        if let path = env["ENGF_LIVE_PICTURE"], let view = window.contentView, let image = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: image)
            try image.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
        Self.scroll(window, name: "monitor first")
        Self.scroll(window, name: "monitor again")
        var cpu = Self.cpu(), worst = 0.0
        for second in 1...seconds {
            let before = Self.cpu()
            let start = second * 37 % max(1, model.connections.count - 40)
            for (i, c) in (moving.prefix(20) + model.connections[start..<min(model.connections.count, start + 20)]).enumerated() {
                let received = UInt64(1_000 * (1 + (second * (i + 3)) % 17)), sent = UInt64(200 + i)
                model.handle(.traffic(id: c.id, bytesSent: sent, bytesReceived: received, at: Date()))
                model.handle(TrafficSampleEvent(app: c.app, at: Date(), bytesIn: received, bytesOut: sent))
            }
            model.secondTick(1)
            Self.spin(1)
            worst = max(worst, Self.cpu() - before)
            if second % 30 == 0 {
                print(String(format: "LIVE second=%d cpu=%.1f%% worst second=%.0f%% memory=%dMB", second, (Self.cpu() - cpu) / 30 * 100, worst * 100, Self.memory()))
                fflush(stdout)
                cpu = Self.cpu(); worst = 0
            }
        }
    }

    static func spin(_ seconds: TimeInterval) {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end { autoreleasepool { _ = RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.02)) } }
    }

    @Test func alerts() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let db = env["ENGF_SNAPSHOT_DB"], let count = env["ENGF_ALERT_ROWS"].flatMap(Int.init) else { return }
        _ = NSApplication.shared
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        let kinds = SecurityAlertKind.allCases, severities: [AlertSeverity] = [.info, .warning, .info, .critical]
        model.securityAlerts = model.connections.prefix(count).enumerated().map { index, c in
            let kind = kinds[index % kinds.count]
            return SecurityAlert(kind: kind, severity: severities[index % 4], message: "\(c.app.name) contacted \(c.endpoint.host ?? c.endpoint.ip), \(kind.title)",
                                 entity: c.endpoint.ip, appNames: [c.app.name], occurredAt: c.lastSeen)
        }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1_400, height: 900), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: NavigationStack { AlertsScreen() }.environment(model))
        window.orderFront(nil)
        defer { window.orderOut(nil) }
        Self.spin(3)
        print("ALERTS", model.securityAlerts.count)
        if let path = env["ENGF_LIVE_PICTURE"], let view = window.contentView, let image = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: image)
            try image.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
        Self.scroll(window, name: "alerts first")
        Self.scroll(window, name: "alerts again")
    }

    @Test func rules() async throws {
        let env = ProcessInfo.processInfo.environment
        guard env["ENGF_RULES_LIVE"] != nil else { return }
        _ = NSApplication.shared
        let model: AppModel
        if let db = env["ENGF_SNAPSHOT_DB"] {
            model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
            await model.load()
        } else {
            model = try FirstRenderPerformanceTests.fixture()
            model.rules = Array(model.rules.prefix(env["ENGF_RULES_LIVE"].flatMap(Int.init) ?? 400))
        }
        print("RULES count \(model.rules.count) groups \(model.groups.count) separators \(model.ruleSeparators.count) blocklists \(model.blocklists.count)")
        let start = ContinuousClock.now
        for _ in 0..<10 { _ = model.ruleRows(suggestions: model.suggestionKinds) }
        print(String(format: "RULES rows alone %.1f ms", (ContinuousClock.now - start) / .milliseconds(10)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1_400, height: 900), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = env["ENGF_RULES_ROOT"] == nil ? NSHostingView(rootView: AnyView(NavigationStack { RulesScreen() }.environment(model))) : NSHostingView(rootView: AnyView(RootView().environment(model)))
        window.orderFront(nil)
        defer { window.orderOut(nil) }
        model.navigate(to: .rules)
        Self.spin(3)
        let scopes: [(String, RulesScope)] = [("group", .group(model.groups[1].id)), ("denied", .smart(.denied)), ("all", .all)]
        for (name, scope) in scopes {
            let times = (0..<6).map { _ -> (stall: Double, cpu: Double) in
                model.rulesScope = scope == .all ? .group(model.groups[2].id) : .all
                Self.spin(0.6)
                let cpu = Self.cpu(), start = ContinuousClock.now
                model.rulesScope = scope
                autoreleasepool { _ = RunLoop.current.run(mode: .default, before: Date()) }
                window.layoutIfNeeded(); window.displayIfNeeded(); CATransaction.flush()
                let stall = (ContinuousClock.now - start) / .milliseconds(1)
                Self.spin(0.5)
                return (stall, (Self.cpu() - cpu) * 1_000)
            }
            let stalls = times.map(\.stall).sorted(), work = times.map(\.cpu).sorted()
            print(String(format: "SWITCH %@ stall median=%.0f ms worst=%.0f ms, cpu median=%.0f ms", name, stalls[3], stalls[5], work[3]))
        }
        if let path = env["ENGF_LIVE_PICTURE"], let view = window.contentView, let image = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: image)
            try image.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
        Self.scroll(window, name: "rules first")
        Self.scroll(window, name: "rules again")
        print("RULES memory", Self.memory())
    }

    static func scroll(_ window: NSWindow, name: String) {
        func all(_ view: NSView) -> [NSScrollView] { (view as? NSScrollView).map { [$0] } ?? [] + view.subviews.flatMap(all) }
        guard let root = window.contentView, let list = all(root).max(by: { ($0.documentView?.frame.height ?? 0) < ($1.documentView?.frame.height ?? 0) }) else { return }
        var times: [Double] = [], y = 0.0
        for _ in 0..<300 {
            let room = (list.documentView?.frame.height ?? 0) - list.contentView.bounds.height
            guard y < room else { break }
            y += 60
            let start = ContinuousClock.now
            list.contentView.scroll(to: NSPoint(x: 0, y: y))
            list.reflectScrolledClipView(list.contentView)
            window.layoutIfNeeded(); window.displayIfNeeded(); CATransaction.flush()
            autoreleasepool { _ = RunLoop.current.run(mode: .default, before: Date()) }
            times.append((ContinuousClock.now - start) / .milliseconds(1))
        }
        times.sort()
        guard !times.isEmpty else { print("SCROLL \(name) nothing to scroll, height", list.documentView?.frame.height ?? 0); return }
        print(String(format: "SCROLL %@ steps=%d height=%.0f median=%.1f ms p95=%.1f ms worst=%.1f ms", name, times.count, list.documentView?.frame.height ?? 0,
                     times[times.count / 2], times[times.count * 95 / 100], times[times.count - 1]))
        list.contentView.scroll(to: .zero)
    }

    static func cpu() -> Double {
        var usage = rusage()
        getrusage(RUSAGE_SELF, &usage)
        return [usage.ru_utime, usage.ru_stime].reduce(0) { $0 + Double($1.tv_sec) + Double($1.tv_usec) / 1_000_000 }
    }

    static func memory() -> Int {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        _ = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) } }
        return Int(info.phys_footprint / 1_048_576)
    }
}
