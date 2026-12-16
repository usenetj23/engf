import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("README windows") struct ReadmeWindowTests {
    @Test func photographWindows() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["ENGF_README_WINDOWS_DIR"], let db = env["ENGF_SNAPSHOT_DB"] else { return }
        UserDefaults.standard.setVolatileDomain(["AppleLocale": "en_US", "AppleLanguages": ["en"]], forName: UserDefaults.argumentDomain)
        let only = env["ENGF_README_WINDOWS_ONLY"]?.split(separator: ",").map(String.init)
        let out = URL(fileURLWithPath: dir, relativeTo: URL(fileURLWithPath: FileManager.default.currentDirectoryPath))
        let copy = FileManager.default.temporaryDirectory.appendingPathComponent("engf-readme-\(UUID().uuidString).sqlite")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: db), to: copy)
        defer { try? FileManager.default.removeItem(at: copy) }
        let model = AppModel(store: try Store(location: .file(copy)), evaluator: CachedRuleEvaluator(), alertQueue: AlertQueue())
        await model.load()
        model.dnsResolver?.stop()
        model.dnsResolver = nil
        let resources = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("Resources")
        model.worldMap = try WorldMap(url: resources.appendingPathComponent("Map/ne_110m_admin_0_countries.geojson"))
        model.countryFlags = CountryFlagLibrary(url: resources.appendingPathComponent("Flags/flags.json"))
        NSApplication.shared.setActivationPolicy(.accessory)
        NSApplication.shared.applicationIconImage = NSImage(contentsOf: resources.appendingPathComponent("AppIcon.icns"))

        func shoot(_ name: String, title: String, _ size: CGSize?, _ view: some View,
                   prepare: (NSWindow) -> Void = { _ in }) async throws {
            if let only, !only.contains(name) { return }
            for (appearance, suffix) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
                try await Self.photograph(view.environment(model), title: title, size: size, appearance: appearance,
                                          to: out.appendingPathComponent("\(name)-\(suffix).png"), prepare: prepare) {
                    Self.showFiltering(model)
                    model.lanRefreshInFlight = true
                    model.lanDevices = []
                }
            }
        }
        let main = NSScreen.screens.map(\.visibleFrame.size).max { $0.width < $1.width } ?? CGSize(width: 1480, height: 900)
        model.route = .networkMonitor
        model.selectedConnectionID = model.connections.filter { $0.app.name == "Zen" && $0.endpoint.host == "github.com" }.max { $0.lastSeen < $1.lastSeen }?.id
        try await shoot("network-monitor", title: "Network Monitor", main, RootView())
        model.route = .rules
        model.selectedRuleID = model.rules.first {
            guard case .app(let app) = $0.condition.app else { return false }
            return app.name == "Code" && $0.action == .allow && "\($0.condition.server)".contains("github.com")
        }?.id
        try await shoot("rules", title: "Rules", main, RootView())
        model.route = .traffic
        try await shoot("traffic-graph", title: "Traffic", main, RootView()) { Self.choose("Graph", in: $0) }
        model.route = .configOverview
        try await shoot("configuration-overview", title: "Overview", main, RootView())
        model.route = .profiles
        model.selectedProfileID = model.profiles.first { $0.name == "Home" }?.id
        try await shoot("profiles", title: "Profiles", main, RootView())
        let lastDay = model.connections.filter { $0.lastSeen > Date().addingTimeInterval(-86_400) }
        model.securityAlerts = SecurityAlertEngine.evaluate(connections: lastDay, rules: model.rules, now: Date())
        model.route = .detections
        try await shoot("detections", title: "Detections", main, RootView()) {
            Self.selectFirstRow(in: $0)
        }
        model.settings.settingsEditingProtected = false
        for (name, tab) in [("settings-general", SettingsTab.general), ("settings-protection", .protection), ("settings-alerts", .alerts)] {
            if let only, !only.contains(name) { continue }
            for (appearance, suffix) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
                let tabs = Self.settingsTabs(model, selected: tab)
                try await Self.photograph(tabs, style: .preference, title: tab.title, size: CGSize(width: 720, height: 780), appearance: appearance,
                                          to: out.appendingPathComponent("\(name)-\(suffix).png"), prepare: Self.growToContent) { Self.showFiltering(model) }
            }
        }
        UserDefaults.standard.set(MapStyleChoice.outlines.rawValue, forKey: "map.style")
        defer { UserDefaults.standard.removeObject(forKey: "map.style") }
        model.route = .map
        model.selectedCountryCode = "US"
        try await shoot("map", title: "Map", main, RootView())
        try await shoot("logs", title: "All", main, LogsView())
        try await shoot("what-was-blocked", title: "What Was Blocked", CGSize(width: 600, height: 580), WhatWasBlockedView())
        if let held = model.connections.first(where: { $0.app.name == "Code" && $0.endpoint.host?.hasSuffix("github.com") == true && $0.direction == .outgoing }) {
            model.enqueueAlert(PendingAlert(app: held.app, endpoint: held.endpoint, interface: held.interface))
            try await shoot("alert", title: "eNGF connection alert", nil, ConnectionAlertView(titlebar: .standard))
        }
    }

    private static func showFiltering(_ model: AppModel) {
        model.status = .active
        model.extensionHealth.lastSeen = Date()
        model.dnsProxyState = .active
        model.dnsBypassed = false
    }

    private static func photograph(_ view: some View, title: String, size: CGSize?, appearance: NSAppearance.Name, to url: URL,
                                   prepare: (NSWindow) -> Void, beforeCapture: () -> Void) async throws {
        let host = NSHostingController(rootView: view.environment(\.locale, Locale(identifier: "en_US"))
            .environment(\.controlActiveState, .key).environment(\.appearsActive, true))
        host.sceneBridgingOptions = .all
        try await photograph(host, style: .unified, title: title, size: size, appearance: appearance, to: url, prepare: prepare, beforeCapture: beforeCapture)
    }

    private static func settingsTabs(_ model: AppModel, selected: SettingsTab) -> NSTabViewController {
        let controller = NSTabViewController()
        controller.tabStyle = .toolbar
        for tab in SettingsTab.allCases {
            let page = SettingsPage(tab: tab, target: .constant(nil)) {
                switch tab {
                case .general: GeneralSettings()
                case .protection: ProtectionSettings()
                case .alerts: AlertsSettings()
                default: EmptyView()
                }
            }
            let host = NSHostingController(rootView: page.environment(model).environment(\.locale, Locale(identifier: "en_US"))
                .environment(\.controlActiveState, .key).environment(\.appearsActive, true))
            host.sizingOptions = []
            let item = NSTabViewItem(viewController: host)
            item.label = tab.title
            item.image = NSImage(systemSymbolName: tab.symbolName, accessibilityDescription: nil)
            controller.addTabViewItem(item)
        }
        controller.selectedTabViewItemIndex = SettingsTab.allCases.firstIndex(of: selected) ?? 0
        return controller
    }

    private static func photograph(_ controller: NSViewController, style: NSWindow.ToolbarStyle, title: String, size: CGSize?,
                                   appearance: NSAppearance.Name, to url: URL, prepare: (NSWindow) -> Void, beforeCapture: () -> Void) async throws {
        let window = FrontWindow(contentViewController: controller)
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        window.toolbarStyle = style
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: appearance)
        if let size {
            window.setContentSize(size)
        } else {
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.isOpaque = false
            window.backgroundColor = .clear
        }
        if let screen = NSScreen.screens.max(by: { $0.visibleFrame.width < $1.visibleFrame.width }) {
            window.setFrameTopLeftPoint(NSPoint(x: screen.visibleFrame.minX, y: screen.visibleFrame.maxY))
        }
        window.orderFrontRegardless()
        NotificationCenter.default.post(name: NSWindow.didBecomeKeyNotification, object: window)
        NotificationCenter.default.post(name: NSWindow.didBecomeMainNotification, object: window)
        defer { window.close() }
        for _ in 0..<100 {
            try await Task.sleep(for: .milliseconds(40))
            Self.pumpRunLoop()
        }
        prepare(window)
        for _ in 0..<50 { try await Task.sleep(for: .milliseconds(40)); pumpRunLoop() }
        window.title = title
        beforeCapture()
        for _ in 0..<10 { try await Task.sleep(for: .milliseconds(40)); pumpRunLoop() }
        let capture = Process()
        capture.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        capture.arguments = ["-x", "-l", String(window.windowNumber), url.path]
        try capture.run()
        capture.waitUntilExit()
        #expect(capture.terminationStatus == 0)
    }

    private static func growToContent(_ window: NSWindow) {
        func scrolls(_ view: NSView) -> [NSScrollView] { ((view as? NSScrollView).map { [$0] } ?? []) + view.subviews.flatMap(scrolls) }
        for _ in 0..<12 {
            guard let scroll = (window.contentView.map(scrolls) ?? []).max(by: { $0.frame.height < $1.frame.height }),
                  let document = scroll.documentView else { return }
            let missing = document.frame.height + scroll.contentInsets.top + scroll.contentInsets.bottom - scroll.frame.height
            guard abs(missing) > 1 else { return }
            var frame = window.frame
            frame.size.height += missing
            frame.origin.y -= missing
            window.setFrame(frame, display: true)
            for _ in 0..<10 { pumpRunLoop() }
        }
    }

    private static func selectFirstRow(in window: NSWindow) {
        func tables(_ view: NSView) -> [NSTableView] { ((view as? NSTableView).map { [$0] } ?? []) + view.subviews.flatMap(tables) }
        let widest = (window.contentView.map(tables) ?? []).max { $0.tableColumns.count < $1.tableColumns.count }
        widest?.selectRowIndexes(IndexSet(integer: 0), byExtendingSelection: false)
    }

    private static func choose(_ label: String, in window: NSWindow) {
        func controls(_ view: NSView) -> [NSSegmentedControl] { ((view as? NSSegmentedControl).map { [$0] } ?? []) + view.subviews.flatMap(controls) }
        for control in (window.contentView?.superview).map(controls) ?? [] {
            guard let index = (0..<control.segmentCount).first(where: { control.label(forSegment: $0) == label }) else { continue }
            control.selectedSegment = index
            control.sendAction(control.action, to: control.target)
            return
        }
        Issue.record("no segment named \(label)")
    }

    private static func pumpRunLoop() { RunLoop.current.run(until: Date().addingTimeInterval(0.01)) }
}

private final class FrontWindow: NSWindow {
    override func constrainFrameRect(_ frameRect: NSRect, to screen: NSScreen?) -> NSRect { frameRect }
    override var isKeyWindow: Bool { true }
    override var isMainWindow: Bool { true }
    @objc(_hasActiveAppearance) var drawsActive: Bool { true }
    @objc(hasKeyAppearance) var drawsKey: Bool { true }
    @objc(hasMainAppearance) var drawsMain: Bool { true }
}
