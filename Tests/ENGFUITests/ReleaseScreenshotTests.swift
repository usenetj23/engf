import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

extension SnapshotTests {
    private static let windowSize = CGSize(width: 1100, height: 720)
    private static let limitsScroll: CGFloat = 712

    @Test func renderReleaseScreenshots() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["ENGF_RELEASE_SHOTS_DIR"], let db = env["ENGF_SNAPSHOT_DB"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let model = try await Self.loadCopy(of: URL(fileURLWithPath: db))
        let browser = model.applications().first { $0.app.bundleID == "com.google.Chrome" } ?? model.applications().first
        func file(_ name: String) -> URL { out.appendingPathComponent(name) }

        try await Self.shootRoutingRule(model, to: file("routing-rule.png"))
        try await Self.shootSettings(model, tab: .protection, size: CGSize(width: 640, height: 420), to: file("inspection-settings.png")) { InspectionSection() }
        try await Self.shootIncidents(model, to: file("incidents.png"))
        try await Self.renderWindow(LogsWindowLayout().environment(model), size: CGSize(width: 1280, height: 720), to: file("logs-window.png"),
                                    settle: 30, toolbar: false)
        try await Self.renderWindow(ConfigurationOverviewScreen().environment(model), size: Self.windowSize, to: file("configuration-overview.png"))
        try await Self.shootContainAgent(model, to: file("ai-agent-profile.png"))
        if let browser { try await Self.shootAppLimits(model, app: browser, to: file("app-limits.png")) }
        try await Self.renderWindow(StatisticsView().environment(model), size: Self.windowSize, to: file("statistics.png"), settle: 30, toolbar: false)
        if let browser {
            model.filterEverything(byApp: browser.app)
            try await Self.renderWindow(NetworkMonitorScreen().environment(model), size: Self.windowSize, to: file("filter-everything.png"))
            model.clearViewScope()
        }
        try await Self.shootSync(model, to: file("encrypted-sync.png"))
        model.dnsResolver?.stop()
    }


    private static func shootRoutingRule(_ model: AppModel, to url: URL) async throws {
        let candidates = model.rules.filter { $0.action == .allow && $0.routeVia == nil && $0.isEnabled }
        guard var rule = candidates.first(where: { if case .app = $0.condition.app { true } else { false } }) ?? candidates.first else { return }
        rule.routeVia = .interface(name: "en0")
        rule.routeIfUnavailable = .block
        model.ruleEditorRequest = RuleEditorRequest(rule: rule, isNew: false, context: nil)
        try await renderWindow(RuleEditorWindow().environment(model), size: CGSize(width: 820, height: 700), to: url)
        model.ruleEditorRequest = nil
    }

    private static func shootIncidents(_ model: AppModel, to url: URL) async throws {
        let now = model.connections.map(\.lastSeen).max() ?? Date()
        let window = model.connections.filter { $0.lastSeen >= now.addingTimeInterval(-86_400) }
        model.securityAlerts = SecurityAlertEngine.evaluate(connections: window, rules: model.rules, now: now)
        let listed = model.incidents.sorted { $0.last > $1.last }
        let chosen = listed.indices.max { score(listed[$0]) < score(listed[$1]) } ?? 0
        try await renderWindow(IncidentsScreen().environment(model), size: CGSize(width: 1100, height: 860), to: url) { selectRow(chosen, in: $0) }
    }

    private static func score(_ incident: Incident) -> Int {
        guard case .program = incident.subject, !incident.techniques.isEmpty, incident.findings.count <= 4 else { return 0 }
        return 1 + incident.confidence.rawValue * 100 + incident.techniques.count * 10 + incident.findings.count
    }

    private static func shootContainAgent(_ model: AppModel, to url: URL) async throws {
        let names = model.connections.lazy.map(\.app).filter { KnownAgent.match(name: $0.name, path: $0.path) != nil }.map(\.name)
        guard let name = names.first, let target = model.agentRef(named: name) else { return }
        try await renderWindow(ContainAgentSheet(agent: target.agent, known: target.known).environment(model),
                         size: CGSize(width: 600, height: 640), to: url, settle: 30)
    }

    private static func shootAppLimits(_ model: AppModel, app: ApplicationSummary, to url: URL) async throws {
        model.updateLimit(for: app.app) { $0.dailyBytes = 2_000_000_000; $0.downBytesPerSecond = 5_000_000 }
        let inspector = ApplicationInspector(app: app, decision: .constant(nil), showGroups: .constant(false))
            .navigationTitle(app.app.name)
        try await renderWindow(inspector.environment(model), size: CGSize(width: 420, height: 720), to: url, settle: 30, titleBar: false,
                               finish: { scroll(in: $0, to: limitsScroll) })
    }

    private static func shootSync(_ model: AppModel, to url: URL) async throws {
        if #available(macOS 26, *) { _ = model.syncIdentity() }
        try await shootSettings(model, tab: .data, size: CGSize(width: 640, height: 360), to: url, finish: { _ in model.ruleSyncProblem = nil }) {
            RuleSyncSection()
        }
    }

    private static func shootSettings<Content: View>(_ model: AppModel, tab: SettingsTab, size: CGSize, to url: URL,
                                                     finish: (NSView) -> Void = { _ in },
                                                     @ViewBuilder section: () -> Content) async throws {
        let page = Form { section() }.formStyle(.grouped).navigationTitle(tab.title)
        try await renderWindow(page.environment(model), size: size, to: url, settle: 24, finish: finish)
    }


    static func renderWindow<V: View>(_ view: V, size: CGSize, to url: URL, settle: Int = 16, toolbar: Bool = true,
                                      titleBar: Bool = true, prepare: (NSView) -> Void = { _ in }, finish: (NSView) -> Void = { _ in }) async throws {
        _ = NSApplication.shared
        let host = NSHostingView(rootView: view.environment(\.locale, Locale(identifier: "en_US")).frame(width: size.width, height: size.height))
        host.sceneBridgingOptions = toolbar ? .all : [.title]
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                              styleMask: titleBar ? [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
                                                  : [.titled, .closable, .miniaturizable, .resizable],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: .aqua)
        window.contentView = host
        window.orderFrontRegardless()
        defer { window.orderOut(nil); window.close() }
        window.layoutIfNeeded()
        await wait(settle)
        prepare(host)
        await wait(settle)
        finish(host)
        await wait(settle)
        guard let frame = titleBar ? host.superview : host else { return }
        frame.layoutSubtreeIfNeeded()
        guard let rep = cached(frame) else { return }
        try rep.representation(using: .png, properties: [:])?.write(to: url)
    }

    private static func cached(_ view: NSView) -> NSBitmapImageRep? {
        guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return nil }
        view.cacheDisplay(in: view.bounds, to: rep)
        return rep
    }

    static func wait(_ steps: Int) async {
        for _ in 0..<steps {
            try? await Task.sleep(for: .milliseconds(40))
            pumpRunLoop()
        }
    }

    private static func pumpRunLoop() { RunLoop.current.run(until: Date().addingTimeInterval(0.01)) }

    private static func views<T: NSView>(of type: T.Type, in view: NSView) -> [T] {
        ((view as? T).map { [$0] } ?? []) + view.subviews.flatMap { views(of: type, in: $0) }
    }

    private static func selectRow(_ row: Int, in host: NSView) {
        guard let table = views(of: NSTableView.self, in: host).max(by: { $0.tableColumns.count < $1.tableColumns.count }),
              row < table.numberOfRows else { return }
        table.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
        table.scrollRowToVisible(row)
    }

    private static func scroll(in host: NSView, to offset: CGFloat) {
        let scrolls = views(of: NSScrollView.self, in: host).filter { !($0.documentView is NSTableView) }
        guard let scroll = scrolls.max(by: { $0.bounds.height < $1.bounds.height }), let document = scroll.documentView else { return }
        let visible = scroll.contentView.bounds.height
        let y = min(offset, max(0, document.bounds.height - visible))
        scroll.contentView.scroll(to: NSPoint(x: 0, y: document.isFlipped ? y : document.bounds.height - visible - y))
        scroll.reflectScrolledClipView(scroll.contentView)
    }

    static func loadCopy(of source: URL) async throws -> AppModel {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-release-shots-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let copy = folder.appendingPathComponent("engf.sqlite")
        try FileManager.default.copyItem(at: source, to: copy)
        for suffix in ["-wal", "-shm"] where FileManager.default.fileExists(atPath: source.path + suffix) {
            try FileManager.default.copyItem(atPath: source.path + suffix, toPath: copy.path + suffix)
        }
        let model = AppModel(store: try Store(location: .file(copy)), evaluator: CachedRuleEvaluator())
        await model.load()
        model.dnsResolver?.stop()
        model.dnsResolver = nil
        return model
    }
}

private struct LogsWindowLayout: View {
    @State private var scope = LogScope(range: .all)

    var body: some View {
        HStack(spacing: 0) {
            List(LogCategory.allCases, selection: .constant(Optional(LogCategory.connections))) { category in
                Label(category.title, systemImage: category.symbol).tag(category)
            }
            .frame(width: 190)
            Divider()
            LogTopicView(category: .connections, scope: $scope)
                .searchable(text: $scope.search, prompt: LogCategory.connections.searchPrompt)
        }
    }
}
