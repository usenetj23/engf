import AppKit
import SwiftUI
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
private final class PicturedUpdater: SoftwareUpdater {
    let canCheckForUpdates = true, hasBetaVersions = true
    var automaticallyChecksForUpdates = true, automaticallyDownloadsUpdates = true, receivesBetaVersions = false
    let lastUpdateCheckDate: Date? = Date().addingTimeInterval(-3_600), readyVersion: String? = nil
    func checkForUpdates() {}
    func installReadyUpdate() {}
}

@MainActor
@Suite("README windows") struct ReadmeWindowTests {
    @Test func photographWindows() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["ENGF_README_WINDOWS_DIR"], let db = env["ENGF_SNAPSHOT_DB"] else { return }
        func choose(_ choices: [String: Any] = [:]) {
            UserDefaults.standard.setVolatileDomain(["AppleLocale": "en_US", "AppleLanguages": ["en"], "map.range": TrafficRange.h24.rawValue].merging(choices) { $1 },
                                                    forName: UserDefaults.argumentDomain)
        }
        choose()
        let only = env["ENGF_README_WINDOWS_ONLY"]?.split(separator: ",").map(String.init)
        let out = URL(fileURLWithPath: dir, relativeTo: URL(fileURLWithPath: FileManager.default.currentDirectoryPath))
        let copy = FileManager.default.temporaryDirectory.appendingPathComponent("engf-readme-\(UUID().uuidString).sqlite")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: db), to: copy)
        defer { try? FileManager.default.removeItem(at: copy) }
        let resources = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("Resources")
        let places = copy.deletingPathExtension()
        try FileManager.default.createDirectory(at: places, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: places) }
        if let cities = env["ENGF_CITY_DB"] { try FileManager.default.copyItem(at: URL(fileURLWithPath: cities), to: places.appendingPathComponent(CityDatabase.fileName)) }
        let geo = GeoIPLibrary(userFolder: places, bundledFiles: ["asn", "country"].map { resources.appendingPathComponent("GeoIP/dbip-\($0)-lite.mmdb") },
                               worldMap: try WorldMap(url: resources.appendingPathComponent("Map/ne_110m_admin_0_countries.geojson")))
        let model = AppModel(store: try Store(location: .file(copy)), evaluator: CachedRuleEvaluator(), geoIP: geo, alertQueue: AlertQueue())
        await model.load()
        model.settings.hasCompletedOnboarding = true
        model.dnsResolver?.stop()
        model.dnsResolver = nil
        model.worldMap = try WorldMap(url: resources.appendingPathComponent("Map/ne_110m_admin_0_countries.geojson"))
        model.detailedWorldMap = try WorldMap(url: resources.appendingPathComponent("Map/ne_50m_admin_0_countries.geojson"))
        model.countryFlags = CountryFlagLibrary(url: resources.appendingPathComponent("Flags/flags.json"))
        model.attachGeoLibrary(geo)
        model.settings.homeLocationSource = .pinned
        model.settings.pinnedHomeLocation = GeoPoint(longitude: 13.40, latitude: 52.52)
        model.refreshHomeLocation()
        for (name, symbol) in [("Home", "house.fill"), ("Work", "briefcase.fill"), ("Phone Hotspot", "iphone")] {
            var profile = model.addProfile(name: name)
            profile.symbolName = symbol
            model.updateProfile(profile)
        }
        model.addProfile(name: "Public Wi-Fi", preset: .publicWiFi)
        NSApplication.shared.setActivationPolicy(.accessory)
        NSApplication.shared.applicationIconImage = NSImage(contentsOf: resources.appendingPathComponent("AppIcon.svg"))

        func shoot(_ name: String, title: String, _ size: CGSize?, _ view: some View,
                   devices: [LanDevice] = [], prepare: (NSWindow) -> Void = { _ in }) async throws {
            if let only, !only.contains(name) { return }
            for (appearance, suffix) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
                try await Self.photograph(view.environment(model), title: title, size: size, appearance: appearance,
                                          to: out.appendingPathComponent("\(name)-\(suffix).png"), prepare: prepare) {
                    Self.showFiltering(model)
                    model.lanRefreshInFlight = true
                    model.lanDevices = devices
                    model.ownAddresses = devices.isEmpty ? [] : Set([IPAddress("192.168.1.16")].compactMap(\.self))
                }
            }
        }
        let main = NSScreen.screens.map(\.visibleFrame.size).max { $0.width < $1.width } ?? CGSize(width: 1480, height: 900)
        model.route = .networkMonitor
        model.monitorRange = .h24
        model.selectedConnectionID = model.connections.filter { $0.app.name == "Zen" && $0.endpoint.host == "github.com" }.max { $0.lastSeen < $1.lastSeen }?.id
        try await shoot("network-monitor", title: "Network Monitor", main, RootView())
        model.route = .rules
        model.selectedRuleID = model.rules.first {
            guard case .app(let app) = $0.condition.app else { return false }
            return app.name == "Code" && $0.action == .allow && $0.condition.server != .any
        }?.id
        try await shoot("rules", title: "Rules", main, RootView())
        model.route = .traffic
        try await shoot("traffic", title: "Traffic", main, RootView())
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
        model.softwareUpdater = PicturedUpdater()
        for (name, tab) in [("settings-general", SettingsTab.general), ("settings-protection", .protection), ("settings-alerts", .alerts)] {
            if let only, !only.contains(name) { continue }
            for (appearance, suffix) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
                let tabs = Self.settingsTabs(model, selected: tab)
                try await Self.photograph(tabs, style: .preference, title: tab.title, size: CGSize(width: 720, height: 780), appearance: appearance,
                                          to: out.appendingPathComponent("\(name)-\(suffix).png"), prepare: Self.growToContent) { Self.showFiltering(model) }
            }
        }
        model.route = .map
        model.selectedCountryCode = "US"
        try await shoot("map", title: "Map", main, RootView())
        model.selectedCountryCode = nil
        try await shoot("map-globe", title: "Map", main, RootView())
        choose(["map.flat": true])
        try await shoot("map-flat", title: "Map", main, RootView())
        choose()
        try await shoot("logs", title: "All", main, LogsView())
        try await shoot("what-was-blocked", title: "What Was Blocked", CGSize(width: 600, height: 580), WhatWasBlockedView())
        if let held = model.connections.first(where: { $0.app.name == "Code" && $0.endpoint.host?.hasSuffix("github.com") == true && $0.direction == .outgoing }) {
            model.enqueueAlert(PendingAlert(app: held.app, endpoint: held.endpoint, interface: held.interface))
            try await shoot("alert", title: "eNGF connection alert", nil, ConnectionAlertView(titlebar: .standard))
        }
        let work = CGSize(width: 1400, height: 820)
        model.settings.checksKnownFlaws = true
        model.route = .networkMonitor
        model.monitorRange = .d30
        model.selectedConnectionID = nil
        for (name, app) in [("flaws", "Python"), ("flaws-online", "Code")] {
            try await shoot(name, title: "Network Monitor", work, RootView()) { Self.selectRow(app, in: $0) }
        }
        let telemetry = Blocklist(name: "Telemetry", source: .imported(path: "/tmp/telemetry.txt"), isEnabled: false,
                                  entries: ["*.telemetry.mozilla.org", "*.data.microsoft.com", "*.events.data.microsoft.com", "*.gstatic.com", "*.googleapis.com"].compactMap(BlocklistEntry.init))
        try await shoot("recorded-matches", title: "Recorded Connections", CGSize(width: 720, height: 420), BlocklistMatchesSheet(list: telemetry))
        let folds = model.mergeableRules()
        if !folds.isEmpty { try await shoot("merge", title: "Tidy Up", CGSize(width: 1000, height: 560), TidyUpView(selecting: [], merging: folds)) }
        if let code = model.rules.first(where: { if case .app(let app) = $0.condition.app { app.name == "Code" } else { false } }) {
            var routed = code
            routed.routeVia = .endpoint(host: "proxy.example.com", port: 8443)
            try await shoot("route-server", title: "Edit Rule", CGSize(width: 820, height: 620),
                            RuleEditorForm(request: RuleEditorRequest(rule: routed, isNew: false), part: .routing))
        }
        model.settings.routingEnabled = true
        model.routingState = .active
        if let code = model.connections.first(where: { $0.app.name == "Code" })?.app {
            model.updateLimit(for: code) { $0.downBytesPerSecond = 2_000_000; $0.upBytesPerSecond = 500_000; $0.limitsOtherUDP = true }
            try await shoot("limits", title: "Code", CGSize(width: 420, height: 196),
                            AppLimitsCard(app: code).padding(Theme.Spacing.l).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top))
        }
        let earlier = model.securityAlerts
        model.securityAlerts = Self.newFindings()
        model.route = .detections
        for (name, kind) in [("finding-port", SecurityAlertKind.newListeningPort), ("finding-key", .idsMatch)] {
            try await shoot(name, title: "Detections", work, RootView()) { Self.selectRow(kind.title, in: $0) }
        }
        model.securityAlerts = earlier
        model.securityAlerts = Self.chain()
        model.route = .incidents
        try await shoot("incidents", title: "Incidents", work, RootView()) { Self.selectFirstRow(in: $0) }
        model.securityAlerts = earlier
        model.showMacBenchmark(try Self.benchmark())
        model.route = .alerts
        try await shoot("mac-benchmark", title: "Alerts", work, RootView().onAppear { model.benchmarkRequested = true }) { Self.selectRow("Firewall stealth mode", in: $0) }
        let node = CaptureProcess(path: "/opt/homebrew/bin/node", signingID: "node")
        model.securityAlerts = [SystemNoticeFindings.finding(for: SecretReadEvent(process: node, subject: "an .env file with keys (Anthropic)", path: "~/Projects/shop/.env", denied: true,
                                                                                   at: Date(), place: "~/Projects/shop", startedBy: "/opt/homebrew/bin/npm"), program: "node")]
        try await shoot("finding-env", title: "Detections", work, RootView()) { Self.selectRow(SecurityAlertKind.secretRead.title, in: $0) }
        model.securityAlerts = earlier
        let report = Self.localModels()
        model.localModels = report
        try await shoot("local-models", title: "Local Models", CGSize(width: 1240, height: 560), HStack(spacing: 0) {
            LocalModelsPane(selection: .constant(report.rows.first?.id), isFound: { _ in true })
            Divider()
            LocalModelDetail(row: report.rows[0], report: report).frame(width: 340)
        })
        try await shoot("mcp-hints", title: "MCP Servers", CGSize(width: 480, height: 300), Form {
            MCPHintsSection(hints: [MCPHint(kind: .package, detail: "@example/server-files"), MCPHint(kind: .plainHTTP, detail: "mcp.example.com"),
                                    MCPHint(kind: .keyInEnvironment, detail: "GITHUB_TOKEN"), MCPHint(kind: .wholeHome, detail: "${HOME}")])
        }.formStyle(.grouped))
        try await shoot("network-object", title: "Network Objects", CGSize(width: 520, height: 250),
                        NewNetworkObjectSheet(request: NetworkObjectRequest(drafts: [NetworkObjectDraft(name: "Office Printer", entry: "192.168.1.30")])) { _ in })
        let falcon = AppIdentity(name: "Falcon", bundleID: "com.crowdstrike.falcon.App", path: "/Applications/Falcon.app",
                                 signing: CodeSigning(kind: .developerID, signerName: "CrowdStrike Inc.", teamID: "X9E956P446", identifier: "com.crowdstrike.falcon.App"))
        try await shoot("monitoring-software", title: "Applications", CGSize(width: 420, height: 420),
                        InspectedAppIdentityCard(app: falcon).padding(Theme.Spacing.l).frame(width: 420, height: 420, alignment: .top))
        model.route = .networkMonitor
        for language in ["de", "es", "fr", "it", "pl", "zh-Hans"] {
            Localization.force(language: language)
            try await shoot("language-\(language)", title: ENGFUI.tr("Network Monitor"), main, RootView()) { Self.selectRow("Zen", in: $0) }
        }
        Localization.force(language: nil)
        try await photographQuestion(to: out, only: only)
        let devices = Self.devices()
        Self.useDevices(model)
        model.route = .traffic
        for mode in [GraphMode.all, .lan, .wan] {
            choose(["traffic.graph.mode": mode.rawValue, "traffic.graph.panels": mode == .all])
            try await shoot("traffic-graph-\(mode.rawValue.lowercased())", title: "Traffic", main, RootView(), devices: devices) { Self.choose("Graph", in: $0) }
        }
    }

    private static func localModels() -> LocalModelReport {
        let now = Date()
        func identity(_ name: String, _ path: String) -> AppIdentity { AppIdentity(name: name, path: path, signing: CodeSigning(kind: .developerID, signerName: name)) }
        let programs = [("Ollama", "/Applications/Ollama.app/Contents/Resources/ollama"), ("LM Studio", "/Applications/LM Studio.app/Contents/MacOS/LM Studio"),
                        ("llama-server", "/opt/homebrew/bin/llama-server")]
        let found = LocalModels(among: programs.map { .init(identity($0.0, $0.1), command: $0.1, isListening: true) }).models
        let sent: [UInt64] = [1_900_000, 412_000, 0], received: [UInt64] = [4_700_000_000, 38_000_000, 0]
        let rows = found.enumerated().map { index, model in
            LocalModelReport.Row(model: model, total: .init(lastSeen: now, sent: sent[index % 3], received: received[index % 3], startedSent: 0, startedReceived: 0,
                                                            localSent: 0, localReceived: 0, blocked: index == 1 ? 14 : 0, isAtLeast: false,
                                                            servers: index == 2 ? 0 : 3 - index, localServers: 0),
                                 ports: [.init(number: [11_434, 1_234, 8_080][index % 3], isOpen: false)],
                                 clients: index == 0 ? [.init(app: identity("Code", "/Applications/Visual Studio Code.app"), lastSeen: now)] : [])
        }
        return LocalModelReport(range: .d7, rows: rows, recorded: 7, parts: 7)
    }

    private static func benchmark() throws -> MacBenchmarkReport {
        let catalog = try MacBenchmarkSectionTests.catalog()
        let benchmark = try #require(catalog.benchmark(forMacOS: 27))
        let checks = catalog.checks(for: benchmark)
        let found = ["firewall-stealth": "Off", "airplay-receiver": "On", "analytics-developers": "On", "personalized-ads": "On", "wake-for-network": "On",
                     "remote-login": "On", "siri": "On", "power-nap": "On", "updates-macos": "Off", "improve-search": "On"]
        let results = checks.map { check in
            let needsAdmin = check.probes.contains { if case .admin = $0 { true } else { false } }
            let state: MacBenchmarkState = check.isManual ? .manual : found[check.id] != nil ? .fail : needsAdmin ? .needsAdmin : check.hardware == .intel ? .notApplicable : .pass
            return (check.id, MacBenchmarkResult(checkID: check.id, state: state, observed: found[check.id]))
        }
        return MacBenchmarkReport(benchmark: benchmark, checks: checks, results: Dictionary(uniqueKeysWithValues: results), checkedAt: Date(), sectionNames: catalog.sections)
    }

    private static func chain() -> [SecurityAlert] {
        let now = Date()
        func finding(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ message: String, _ ago: TimeInterval, bytes: UInt64 = 0) -> SecurityAlert {
            SecurityAlert(kind: kind, severity: severity, message: message, entity: "app:SyncHelper", appNames: ["SyncHelper"], occurredAt: now.addingTimeInterval(-ago), bytes: bytes)
        }
        return [
            finding(.launchItem, .warning, "A new launch item starts SyncHelper", 5_400),
            finding(.secretRead, .warning, "SyncHelper read an .env file with keys (GitHub)", 3_900),
            finding(.secretReadThenConnected, .critical, "SyncHelper read an .env file with keys (GitHub), then SyncHelper connected to 203.0.113.24, which it had not used before.", 3_840),
            finding(.beacon, .warning, "SyncHelper connects to 203.0.113.24 about every 60 seconds", 2_100),
            finding(.unusualUpload, .critical, "SyncHelper sent 1.8 GB in one day. Its usual day was 2 MB, its highest 9 MB", 600, bytes: 1_800_000_000)]
    }

    private static func newFindings() -> [SecurityAlert] {
        let now = Date()
        return [
            SecurityAlert(kind: .newListeningPort, severity: .warning, message: "node started to accept connections from the network. TCP port: 3000",
                          entity: "app:node", appNames: ["node"], occurredAt: now.addingTimeInterval(-540)),
            SecurityAlert(kind: .unusualUpload, severity: .warning, message: "Python sent 4.2 GB in one day. Its usual day was 85 MB, its highest 310 MB",
                          entity: "app:Python", appNames: ["Python"], occurredAt: now.addingTimeInterval(-2_400), bytes: 4_200_000_000),
            SecurityAlert(kind: .industrialProtocol, severity: .warning, message: "Python used an industrial protocol for the first time. S7comm: 192.0.2.20",
                          entity: "app:Python", appNames: ["Python"], occurredAt: now.addingTimeInterval(-7_300)),
            SecurityAlert(kind: .idsMatch, severity: .critical, message: "Python to api.example.com on port 80 matched Anthropic API key sent unencrypted", entity: "api.example.com",
                          appNames: ["Python"], occurredAt: now.addingTimeInterval(-9_800))]
    }

    private func photographQuestion(to out: URL, only: [String]?) async throws {
        if let only, !only.contains("ai-question") { return }
        let question = ControlQuestion(change: "Block telemetry.example.com for every application", details: ["telemetry.example.com"], origin: .aiApp)
        for (appearance, suffix) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            let alert = ControlQuestionAlert.make(question, caller: ["/Applications/Claude.app/Contents/MacOS/Claude"])
            alert.icon = NSApplication.shared.applicationIconImage
            alert.window.appearance = NSAppearance(named: appearance)
            alert.layout()
            alert.window.center()
            let sheet = NSWindow(contentRect: alert.window.frame.insetBy(dx: -40, dy: -40), styleMask: .borderless, backing: .buffered, defer: false)
            sheet.isReleasedWhenClosed = false
            sheet.backgroundColor = appearance == .aqua ? .white : NSColor(white: 0.12, alpha: 1)
            (sheet.level, alert.window.level) = (.floating, .modalPanel)
            sheet.orderFrontRegardless()
            alert.window.orderFrontRegardless()
            defer { alert.window.close(); sheet.close() }
            for _ in 0..<50 { try await Task.sleep(for: .milliseconds(40)); Self.pumpRunLoop() }
            let area = sheet.frame, top = (NSScreen.screens.first?.frame.maxY ?? 0) - area.maxY
            try Self.capture(["-R", "\(area.minX),\(top),\(area.width),\(area.height)"], to: out.appendingPathComponent("ai-question-\(suffix).png"))
        }
    }

    private static func devices() -> [LanDevice] {
        let known: [(Int, String, String?)] = [
            (1, "Router", "MikroTik"), (10, "Storage", "Synology"), (20, "Living Room TV", "Samsung"), (21, "PlayStation 5", "Sony"), (22, "HomePod Kitchen", "Apple"),
            (30, "Office Printer", "Brother"), (31, "iPhone", "Apple"), (32, "iPad", "Apple"), (33, "MacBook Air", "Apple"), (40, "Hue Bridge", "Signify"),
            (41, "Shelly Plug", "Shelly"), (70, "Front Door Camera", "Hikvision")]
        return known.enumerated().map { index, device in
            LanDevice(ip: "192.168.1.\(device.0)", interface: "en0", mac: String(format: "02:00:5e:00:53:%02x", index), hostname: device.1, vendor: device.2,
                      source: device.0 == 1 ? .gateway : .arp, isTrusted: true)
        }
    }

    private static func useDevices(_ model: AppModel) {
        let uses: [(String, Int, UInt16, UInt64)] = [("Music", 22, 7000, 48_000_000), ("TV", 20, 7000, 310_000_000), ("Code", 10, 445, 92_000_000), ("Safari", 40, 443, 1_200_000), ("Docker", 10, 5000, 21_000_000)]
        for (name, address, port, bytes) in uses {
            guard let app = model.connections.first(where: { $0.app.name == name })?.app else { continue }
            let ip = "192.168.1.\(address)"
            let endpoint = Endpoint(host: ip, ip: ip, port: port, transport: .tcp, geo: nil)
            let connection = Connection(app: app, endpoint: endpoint, bytesSent: bytes / 9, bytesReceived: bytes, isLive: true, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: ""))
            model.handle(.opened(connection))
            model.flowTraffic.record([(connection.id, bytes, bytes / 9)], at: Date())
        }
        model.refreshConnections()
    }

    private static func showFiltering(_ model: AppModel) {
        model.status = .active
        model.extensionHealth.lastSeen = Date()
        model.dnsProxyState = .active
        model.dnsBypassed = false
    }

    private static func photograph(_ view: some View, title: String, size: CGSize?, appearance: NSAppearance.Name, to url: URL,
                                   prepare: (NSWindow) -> Void, beforeCapture: () -> Void) async throws {
        let host = NSHostingController(rootView: view.environment(\.locale, Locale(identifier: "en_US")).environment(\.mapAsPicture, true)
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
        window.level = NSWindow.Level(rawValue: Int(CGWindowLevelForKey(.desktopWindow)) - 1)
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
        try capture(["-l", String(window.windowNumber)], to: url)
    }

    private static func capture(_ what: [String], to url: URL) throws {
        let capture = Process()
        capture.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        capture.arguments = ["-x"] + what + [url.path]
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

    private static func selectRow(_ text: String, in window: NSWindow) {
        func tables(_ view: NSView) -> [NSTableView] { ((view as? NSTableView).map { [$0] } ?? []) + view.subviews.flatMap(tables) }
        func shows(_ view: NSView) -> Bool {
            (view as? ContentCell)?.content.parts.contains { if case .text(text, _, _) = $0 { true } else { false } } == true || view.subviews.contains(where: shows)
        }
        guard let table = (window.contentView.map(tables) ?? []).max(by: { $0.tableColumns.count < $1.tableColumns.count }) else { return }
        for row in 0..<table.numberOfRows {
            guard let view = table.view(atColumn: 0, row: row, makeIfNecessary: true), shows(view) else { continue }
            table.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
            table.scrollRowToVisible(row)
            return
        }
        Issue.record("no row named \(text)")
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
