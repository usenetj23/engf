import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Snapshots") struct SnapshotTests {
    static func render<V: View>(_ view: V, size: CGSize, appearance: NSAppearance.Name, to url: URL) throws {
        let hosted = host(view, size: size, appearance: appearance)
        guard let picture = picture(of: hosted) else { return }
        SnapshotCheck.expectDrawn(picture, size: size, name: url.lastPathComponent, titleBar: hosted.titleBar)
        try picture.representation(using: .png, properties: [:])?.write(to: url)
    }

    struct Hosted {
        let window: NSWindow
        let view: NSView

        @MainActor var titleBar: CGFloat { window.frame.height - window.contentLayoutRect.height }
    }

    static func host<V: View>(_ view: V, size: CGSize, appearance: NSAppearance.Name,
                              style: NSWindow.StyleMask = [.titled, .fullSizeContentView]) -> Hosted {
        _ = NSApplication.shared
        if let language = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_LANGUAGE"] { Localization.force(language: language) }
        forgetColumnLayouts()
        let host = NSHostingView(rootView: view.environment(\.locale, Localization.locale).frame(width: size.width, height: size.height))
        host.frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(contentRect: host.frame, styleMask: style, backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: appearance)
        window.contentView = host
        window.layoutIfNeeded()
        for _ in 0..<8 { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
        host.layoutSubtreeIfNeeded()
        return Hosted(window: window, view: host)
    }

    static func picture(of hosted: Hosted) -> NSBitmapImageRep? {
        let host = hosted.view
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else {
            Issue.record("no bitmap for a view of \(host.bounds.size)")
            return nil
        }
        host.cacheDisplay(in: host.bounds, to: rep)
        return opaque(rep, appearance: hosted.window.effectiveAppearance)
    }

    static func forgetColumnLayouts() {
        let defaults = UserDefaults.standard
        for key in defaults.dictionaryRepresentation().keys where key.hasPrefix("engf.") && key.hasSuffix("columnLayout") {
            defaults.removeObject(forKey: key)
        }
    }

    static func opaque(_ rep: NSBitmapImageRep, appearance: NSAppearance) -> NSBitmapImageRep {
        guard let out = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: rep.pixelsWide, pixelsHigh: rep.pixelsHigh, bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)
        else { return rep }
        out.size = rep.size
        guard let context = NSGraphicsContext(bitmapImageRep: out) else { return rep }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        appearance.performAsCurrentDrawingAppearance {
            NSColor.windowBackgroundColor.setFill()
            NSRect(origin: .zero, size: rep.size).fill()
        }
        rep.draw(in: NSRect(origin: .zero, size: rep.size), from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: false, hints: nil)
        NSGraphicsContext.restoreGraphicsState()
        return out
    }

    static let settingsTabs: [(SettingsTab, AnyView)] = [
        (.general, AnyView(GeneralSettings())), (.protection, AnyView(ProtectionSettings())), (.alerts, AnyView(AlertsSettings())),
        (.intelligence, AnyView(IntelligenceSettings())), (.locations, AnyView(LocationsSettings())), (.data, AnyView(DataSettings())),
        (.permissions, AnyView(PermissionsSettings())),
        (.diagnostics, AnyView(DiagnosticsSettings())),
    ]

    static let bundledWorldMap: WorldMap = {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return (try? WorldMap(url: root.appendingPathComponent("Resources/Map/ne_110m_admin_0_countries.geojson"))) ?? .empty
    }()

    static func renderFitting<V: View>(_ view: V, appearance: NSAppearance.Name, to url: URL) throws {
        _ = NSApplication.shared
        let probe = NSHostingView(rootView: view)
        probe.layoutSubtreeIfNeeded()
        let size = probe.fittingSize
        try render(view, size: CGSize(width: max(size.width, 1), height: max(size.height, 1)), appearance: appearance, to: url)
    }

    @Test func renderScreens() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            for route in Route.allCases {
                let m = AppModel.preview
                m.route = route
                m.worldMap = Self.bundledWorldMap
                try Self.render(RootView().environment(m), size: CGSize(width: 1280, height: 800), appearance: scheme, to: out.appendingPathComponent("root-\(route.rawValue)-\(name).png"))
            }
            try Self.render(LanDevicesView().environment(AppModel.preview), size: CGSize(width: 1040, height: 640), appearance: scheme, to: out.appendingPathComponent("window-lan-devices-\(name).png"))
            try Self.render(StatisticsView().environment(AppModel.preview), size: CGSize(width: 920, height: 720), appearance: scheme, to: out.appendingPathComponent("window-statistics-\(name).png"))
            let m = AppModel.preview
            for (tab, view) in Self.settingsTabs {
                try Self.render(view.environment(m), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("settings-\(tab.rawValue)-\(name).png"))
            }
            let fresh = AppModel.preview
            fresh.isFreshInstall = true
            for (index, page) in OnboardingSheet.Page.allCases.enumerated() {
                try Self.render(OnboardingSheet(page: page).environment(fresh), size: CGSize(width: Theme.Sheet.wide, height: 520), appearance: scheme, to: out.appendingPathComponent("firstrun-\(index)-\(name).png"))
            }
            let chosen = AppModel.preview
            chosen.chooseThreatProvider(.virustotal)
            chosen.updateSettings { $0.aiExplanationsEnabled = true; $0.aiProvider = .anthropic }
            for (page, file) in [(OnboardingSheet.Page.reputation, "reputation"), (.ai, "ai")] {
                try Self.render(OnboardingSheet(page: page).environment(chosen), size: CGSize(width: Theme.Sheet.wide, height: 520), appearance: scheme, to: out.appendingPathComponent("firstrun-chosen-\(file)-\(name).png"))
            }
            let learned = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
            learned.bootstrapDefaults()
            learned.settings.learningReviewSince = Date().addingTimeInterval(-3_600)
            learned.handle(.opened(T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1", count: 3)))
            learned.handle(.opened(T.flow(T.browser, host: "www.site.example", ip: "203.0.113.3")))
            learned.refreshConnections()
            try Self.render(LearningReviewSheet().environment(learned), size: CGSize(width: 640, height: 560), appearance: scheme, to: out.appendingPathComponent("learning-review-\(name).png"))
            try Self.render(MenuBarPanel().environment(m).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40), appearance: scheme, to: out.appendingPathComponent("menubar-\(name).png"))
            let watching = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
            watching.bootstrapDefaults()
            watching.isLoaded = true
            watching.countryFlags = CountryFlagLibrary(url: URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../Resources/Flags/flags.json"))
            watching.trackerCatalog = TrackerCatalog(version: 1, trackers: [.init(name: "Pixel", company: "Adco", category: .advertising, domains: ["tracker.example"])])
            for (host, ip) in [("wss.chat.example", "203.0.113.1"), ("files.chat.example", "203.0.113.2"), ("ads.tracker.example", "203.0.113.4")] {
                watching.handle(.opened(T.flow(T.slack, host: host, ip: ip, count: 3, sent: 40_000, recv: 900_000)))
            }
            watching.handle(.opened(T.flow(T.slack, host: "plain.other.example", ip: "203.0.113.6", port: 80)))
            watching.refreshConnections()
            watching.selectedNewAppID = T.slack.id
            try Self.render(QuarantineScreen().environment(watching), size: CGSize(width: 1240, height: 760), appearance: scheme, to: out.appendingPathComponent("quarantine-\(name).png"))
            let busy = T.model()
            busy.status = .active
            busy.liveInRate = 184_000; busy.liveOutRate = 2_400_000
            busy.decideTemporarily(.deny, forApp: T.slack, .fiveMinutes)
            busy.appRates = [T.slack.id: 2_400_000, T.browser.id: 180_000]
            try Self.render(MenuBarPanel().environment(busy).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40), appearance: scheme, to: out.appendingPathComponent("menubar-busy-\(name).png"))
            try Self.renderAlert(insight: false, appearance: scheme, to: out.appendingPathComponent("alert-\(name).png"))
        }
    }

    static func featuresOff() -> AppModel { T.model() }

    static func featuresOn() -> AppModel {
        let m = T.model()
        m.settings.aiExplanationsEnabled = true
        m.settings.aiProvider = .custom
        m.settings.aiEndpointURL = "http://127.0.0.1:8000/v1"
        m.settings.threatIntelProvider = .abuseipdb
        m.settings.threatIntelAPIKey = "test-key"
        m.settings.shodanAPIKey = "test-key"
        m.settings.routingEnabled = true
        m.settings.inspectionEnabled = true
        m.settings.intrusionDetection = true
        m.settings.syslogTarget = "syslog.example:514"
        m.settings.reportSchedule = .daily
        m.settings.webhookURL = "https://hooks.example/x"
        return m
    }

    static func alertModel(insight: Bool) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), alertQueue: AlertQueue())
        if insight { m.settings.shodanAPIKey = "test-key" }
        m.enqueueAlert(PendingAlert(app: T.browser, endpoint: Endpoint(host: "www.site.example", ip: "203.0.113.3", port: 443, transport: .tcp)))
        return m
    }

    static func renderAlert(insight: Bool, appearance: NSAppearance.Name, to url: URL) throws {
        let m = try alertModel(insight: insight)
        try withKnownIssue("macOS 27 captures active glass as empty", isIntermittent: true) {
            try renderFitting(ConnectionAlertView().environment(m), appearance: appearance, to: url)
        } when: {
            if #available(macOS 27, *) { true } else { false }
        } matching: { $0.comments.contains { $0.rawValue.contains(": blank, ") } }
    }

    @Test func renderFeatureStates() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let models = [("off", Self.featuresOff()), ("on", Self.featuresOn())]
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            for (state, m) in models {
                for (tab, view) in Self.settingsTabs {
                    try Self.render(view.environment(m), size: CGSize(width: 640, height: 640), appearance: scheme,
                                    to: out.appendingPathComponent("settings-\(tab.rawValue)-\(state)-\(name).png"))
                }
            }
            for (variant, insight) in [("compact", false), ("insight", true)] {
                try Self.renderAlert(insight: insight, appearance: scheme, to: out.appendingPathComponent("alert-\(variant)-\(name).png"))
            }
        }
    }

    @Test func renderFilterNotInUse() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let m = AppModel.preview
        m.status = .monitoringOnly
        m.filterProblem = "Lost contact with the filter extension; reconnecting"
        m.selfCheckOutcome = .failed([.versionMismatch(running: "0.2.1 (200)", expected: "0.3.0 (205)")])
        m.reinstallFilter = {}
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            m.route = .rules
            try Self.render(RootView().environment(m), size: CGSize(width: 1280, height: 800), appearance: scheme, to: out.appendingPathComponent("stalled-root-\(name).png"))
            try Self.render(GeneralSettings().environment(m), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("stalled-settings-general-\(name).png"))
            try Self.render(ProtectionSettings().environment(m), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("stalled-settings-protection-\(name).png"))
            try Self.render(MenuBarPanel().environment(m).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40), appearance: scheme, to: out.appendingPathComponent("stalled-menubar-\(name).png"))
        }
    }

    @Test func renderTablesAtInspectorWidths() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let m = T.model()
        let group = m.defaultGroup!.id
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: T.slack.name, bundleID: T.slack.bundleID)), server: .domain("chat.example")), groupID: group))
        _ = m.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain("tracker.example"), port: .range(8000, 8100)), groupID: group))
        for width in [868.0, 1048.0] {
            let size = CGSize(width: width, height: 360)
            let tag = Int(width)
            try Self.render(NetworkMonitorScreen().environment(m), size: size, appearance: .aqua, to: out.appendingPathComponent("table-monitor-\(tag).png"))
            try Self.render(ApplicationsScreen().environment(m), size: size, appearance: .aqua, to: out.appendingPathComponent("table-applications-\(tag).png"))
            try Self.render(RulesScreen().environment(m), size: CGSize(width: width, height: 360), appearance: .aqua, to: out.appendingPathComponent("table-rules-\(tag).png"))
        }
    }

    @Test func renderScreensWithRecordedData() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["ENGF_SNAPSHOT_DIR"], let db = env["ENGF_SNAPSHOT_DB"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        var library: GeoIPLibrary?
        var worldMap = WorldMap.empty
        if let resources = env["ENGF_RESOURCES"] {
            let map = URL(fileURLWithPath: resources).appendingPathComponent("Map/ne_110m_admin_0_countries.geojson")
            worldMap = (try? WorldMap(url: map)) ?? .empty
            if let geoDir = env["ENGF_GEOIP_DIR"] {
                library = GeoIPLibrary(userFolder: URL(fileURLWithPath: geoDir),
                                       bundledFiles: ["asn", "country"].map { URL(fileURLWithPath: resources).appendingPathComponent("GeoIP/dbip-\($0)-lite.mmdb") },
                                       worldMap: worldMap)
            }
        }
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator(), geoIP: library)
        model.worldMap = worldMap
        if let library { model.attachGeoLibrary(library) }
        await model.load()
        if let library {
            model.applyLocations(model.connections.reduce(into: [:]) { $0[$1.id] = library.lookup(ip: $1.endpoint.ip) })
        }
        model.selectedConnectionID = model.connections.first?.id
        model.selectedCountryCode = model.connections.compactMap { $0.endpoint.geo?.countryCode }.first { $0 != "LAN" }
        let size = CGSize(width: 1056, height: 740)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try Self.render(NetworkMonitorScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-monitor-\(name).png"))
            try Self.render(TrafficScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-traffic-\(name).png"))
            try Self.render(MapScreen().environment(model).environment(\.mapAsPicture, true), size: size, appearance: scheme, to: out.appendingPathComponent("data-map-\(name).png"))
            UserDefaults.standard.set(false, forKey: "map.connectionsPanel")
            try Self.render(MapScreen().environment(model).environment(\.mapAsPicture, true), size: size, appearance: scheme, to: out.appendingPathComponent("data-map-collapsed-\(name).png"))
            UserDefaults.standard.removeObject(forKey: "map.connectionsPanel")
            try Self.render(RulesScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-rules-\(name).png"))
            try Self.render(ApplicationsScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-applications-\(name).png"))
            try Self.render(ProfilesScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-profiles-\(name).png"))
            try Self.render(BlocklistsScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-blocklists-\(name).png"))
            for (tab, view) in Self.settingsTabs {
                try Self.render(view.environment(model), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("data-settings-\(tab.rawValue)-\(name).png"))
            }
            try Self.render(MenuBarPanel().environment(model).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40), appearance: scheme, to: out.appendingPathComponent("data-menubar-\(name).png"))
        }
    }

    @Test func sectionSwitchSettles() async throws {
        guard let db = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] else { return }
        _ = NSApplication.shared
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        func spin(_ seconds: Double) -> Double {
            let cpu = clock()
            let end = Date().addingTimeInterval(seconds)
            while Date() < end { RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.01)) }
            return Double(clock() - cpu) / Double(CLOCKS_PER_SEC) / seconds
        }
        for width in [1100.0, 1280] {
            let size = CGSize(width: width, height: 760)
            let host = NSHostingView(rootView: RootView().environment(model).frame(width: size.width, height: size.height))
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled, .resizable, .fullSizeContentView],
                                  backing: .buffered, defer: false)
            window.contentView = host
            window.orderFrontRegardless()
            for (from, to) in [(Route.traffic, Route.networkMonitor), (.networkMonitor, .map), (.map, .rules), (.rules, .applications),
                               (.applications, .blocklists), (.blocklists, .networkMonitor)] {
                model.select(from)
                _ = spin(0.6)
                model.select(to)
                _ = spin(1.5)
                let load = spin(1.5)
                print("width \(Int(width)) \(from.rawValue) -> \(to.rawValue): main thread load \(String(format: "%.2f", load))")
                #expect(load < 0.35, "\(from.rawValue) -> \(to.rawValue) at width \(Int(width)) keeps the main thread busy")
            }
            window.orderOut(nil)
        }
    }

    @Test func sidebarRowsRespondToClicks() async throws {
        guard let db = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] else { return }
        _ = NSApplication.shared
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        func spin(_ seconds: Double) {
            let end = Date().addingTimeInterval(seconds)
            while Date() < end { RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.01)) }
        }
        let size = CGSize(width: 1280, height: 760)
        let host = NSHostingView(rootView: RootView().environment(model).frame(width: size.width, height: size.height))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled, .resizable, .fullSizeContentView],
                              backing: .buffered, defer: false)
        window.contentView = host
        window.makeKeyAndOrderFront(nil)
        model.select(.traffic)
        spin(1.5)
        func tables(in view: NSView) -> [NSTableView] {
            (view as? NSTableView).map { [$0] } ?? [] + view.subviews.flatMap(tables(in:))
        }
        func allTables(_ view: NSView) -> [NSTableView] {
            var out: [NSTableView] = []
            if let t = view as? NSTableView { out.append(t) }
            for sub in view.subviews { out += allTables(sub) }
            return out
        }
        guard let sidebar = allTables(host).min(by: { $0.convert($0.bounds, to: nil).minX < $1.convert($1.bounds, to: nil).minX }) else {
            Issue.record("sidebar table not found"); return
        }
        print("sidebar rows:", sidebar.numberOfRows)
        func click(row: Int) {
            guard sidebar.delegate?.tableView?(sidebar, shouldSelectRow: row) ?? true else { print("row \(row) refuses selection"); return }
            sidebar.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
        }
        var reached: Set<Route> = [.traffic]
        for row in 0..<sidebar.numberOfRows {
            model.select(.traffic); spin(0.5)
            if model.route != .traffic { model.select(.map); spin(0.5) }
            let before = model.route
            click(row: row)
            spin(1.0)
            print("click row \(row): \(before.rawValue) -> \(model.route.rawValue)")
            reached.insert(model.route)
        }
        #expect(reached.isSuperset(of: [.networkMonitor, .traffic, .map, .rules, .blocklists]))
        window.orderOut(nil)
    }
}
